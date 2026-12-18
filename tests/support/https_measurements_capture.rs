//! Bounded stream instrumentation for the isolated HC09 fixture.
//! Records are TLS/WS records, never IP packets. Payloads are not exported.
use serde_json::{json, Value};
use crate::client_hello::ClientHello;
use std::{
    fs::File,
    io::{BufWriter, Write},
    net::SocketAddr,
    path::Path,
    sync::{atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering}, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::{watch, Semaphore}, task::{JoinHandle, JoinSet}, time::timeout};

pub const MAX_HELLO: usize = 16 * 1024;
pub const MAX_RECORD: usize = 16 * 1024 + 256;
pub const MAX_CONNECTIONS: usize = 8;
const MAX_EVENTS: usize = 1_000_000;

#[derive(Clone)]
pub struct Evidence(Arc<Journal>);
struct Journal { start: Instant, phase: Mutex<String>, output: Mutex<BufWriter<File>>, count: AtomicUsize }
impl Evidence {
    pub fn new(path: &Path) -> Self {
        Self(Arc::new(Journal { start: Instant::now(), phase: Mutex::new("setup".into()), output: Mutex::new(BufWriter::new(File::create(path).unwrap())), count: AtomicUsize::new(0) }))
    }
    pub fn phase(&self, phase: &str) { *self.0.phase.lock().unwrap() = phase.into(); self.event(json!({"kind":"phase", "name":phase})); }
    pub fn event(&self, mut value: Value) {
        assert!(self.0.count.fetch_add(1, Ordering::Relaxed) < MAX_EVENTS, "bounded evidence event limit exceeded; run invalid");
        value["elapsed_us"] = json!(self.0.start.elapsed().as_micros() as u64);
        value["phase"] = json!(*self.0.phase.lock().unwrap());
        let mut output = self.0.output.lock().unwrap();
        serde_json::to_writer(&mut *output, &value).unwrap();
        output.write_all(b"\n").unwrap();
    }
    pub fn flush(&self) { self.0.output.lock().unwrap().flush().unwrap(); }
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
    if bytes.len() < n { return Err("truncated field"); }
    let (a,b) = bytes.split_at(n); *bytes = b; Ok(a)
}
fn u8v(bytes: &mut &[u8]) -> Result<usize, &'static str> { Ok(take(bytes, 1)?[0] as usize) }
fn u16v(bytes: &mut &[u8]) -> Result<usize, &'static str> { let x=take(bytes, 2)?; Ok(u16::from_be_bytes([x[0],x[1]]) as usize) }
fn vector8<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], &'static str> { let n=u8v(bytes)?; take(bytes,n) }
fn vector16<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], &'static str> { let n=u16v(bytes)?; take(bytes,n) }
fn words(bytes: &[u8]) -> Result<Vec<u16>, &'static str> {
    if bytes.len()%2 != 0 { return Err("odd u16 vector"); }
    Ok(bytes.chunks_exact(2).map(|v|u16::from_be_bytes([v[0],v[1]])).collect())
}

/// Parse only public fingerprint fields; random, session id and key shares omitted.
pub fn client_hello(mut body: &[u8]) -> Result<Value, &'static str> {
    let legacy_version=u16v(&mut body)?;
    take(&mut body,32)?;
    let session_id_len=vector8(&mut body)?.len();
    let ciphers=words(vector16(&mut body)?)?;
    let compression=vector8(&mut body)?.to_vec();
    let mut extensions=vector16(&mut body)?;
    if !body.is_empty() { return Err("trailing hello bytes"); }
    let mut types=Vec::new(); let mut versions=Vec::new(); let mut groups=Vec::new();
    let mut alpn=Vec::new(); let mut sni=Vec::new();
    while !extensions.is_empty() {
        let typ=u16v(&mut extensions)?; let mut value=vector16(&mut extensions)?; types.push(typ);
        match typ {
            0 => { let mut names=vector16(&mut value)?; while !names.is_empty() { let kind=u8v(&mut names)?; let name=vector16(&mut names)?; if kind==0 { sni.push(String::from_utf8_lossy(name).into_owned()); } } },
            10 => groups=words(vector16(&mut value)?)?,
            16 => { let mut protocols=vector16(&mut value)?; while !protocols.is_empty() { alpn.push(String::from_utf8_lossy(vector8(&mut protocols)?).into_owned()); } },
            43 => versions=words(vector8(&mut value)?)?,
            _ => (),
        }
    }
    Ok(json!({"legacy_version":legacy_version,"session_id_len":session_id_len,"cipher_suites":ciphers,"compression_methods":compression,"extension_types":types,"supported_versions":versions,"supported_groups":groups,"sni":sni,"alpn_offered":alpn,"has_pre_shared_key":types.contains(&41),"has_early_data":types.contains(&42)}))
}

fn server_hello(mut body: &[u8]) -> Result<Value, &'static str> {
    let legacy_version=u16v(&mut body)?; take(&mut body,32)?; vector8(&mut body)?;
    let cipher=u16v(&mut body)?; u8v(&mut body)?; let mut extensions=vector16(&mut body)?;
    let mut selected_version=None;
    while !extensions.is_empty() { let typ=u16v(&mut extensions)?; let mut v=vector16(&mut extensions)?; if typ==43 { selected_version=Some(u16v(&mut v)?); } }
    Ok(json!({"legacy_version":legacy_version,"selected_version":selected_version,"cipher_suite":cipher}))
}

#[derive(Default)]
pub struct TlsDissector { bytes: Vec<u8>, handshake: Vec<u8>, hello_done: bool, stopped: bool }
impl TlsDissector {
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Value>, &'static str> {
        if self.stopped { return Ok(Vec::new()); }
        let mut events=Vec::new();
        // Consume incrementally: caller read size cannot enlarge retained buffers.
        for &byte in input {
            self.bytes.push(byte);
            if self.bytes.len()<5 { continue; }
            let kind=self.bytes[0];
            if !matches!(kind,20..=23) || self.bytes[1]!=3 { return Err("not a TLS record"); }
            let len=u16::from_be_bytes([self.bytes[3],self.bytes[4]]) as usize;
            if len>MAX_RECORD { return Err("oversized TLS record"); }
            if self.bytes.len()!=5+len { continue; }
            events.push(json!({"kind":"tls_record","content_type":kind,"record_version":u16::from_be_bytes([self.bytes[1],self.bytes[2]]),"payload_bytes":len,"wire_bytes":5+len}));
            if kind==22 && !self.hello_done {
                if self.handshake.len()+len>MAX_HELLO { return Err("oversized hello"); }
                self.handshake.extend_from_slice(&self.bytes[5..]);
                if self.handshake.len()>=4 {
                    let hlen=((self.handshake[1] as usize)<<16)|((self.handshake[2] as usize)<<8)|self.handshake[3] as usize;
                    if hlen+4>MAX_HELLO { return Err("oversized hello declaration"); }
                    if self.handshake.len()>=hlen+4 {
                        let mut hello=match self.handshake[0] { 1=>client_hello(&self.handshake[4..4+hlen])?, 2=>server_hello(&self.handshake[4..4+hlen])?, _=>return Err("first handshake is not hello") };
                        if self.handshake[0]==1 {
                            let parsed=ClientHello::parse(&self.handshake[..4+hlen])?;
                            hello["ja4"]=json!(parsed.ja4()); hello["ja3_string"]=json!(parsed.ja3_string());
                            hello["extension_sizes"]=json!(parsed.extensions); hello["record_bytes"]=json!(5+len);
                        }
                        hello["kind"]=json!(if self.handshake[0]==1 {"client_hello"} else {"server_hello"});
                        events.push(hello); self.hello_done=true; self.handshake.clear();
                    }
                }
            }
            self.bytes.clear();
        }
        Ok(events)
    }
    pub fn pending(&self)->usize { self.bytes.len()+self.handshake.len() }
}

#[derive(Default)]
struct WsDissector { header: Vec<u8>, upgraded: bool, frame: Vec<u8>, remaining: u64 }
impl WsDissector {
    fn feed(&mut self, input: &[u8])->Result<Vec<Value>, &'static str> {
        let mut events=Vec::new();
        for &byte in input {
            if !self.upgraded {
                self.header.push(byte);
                if self.header.len()>8192 { return Err("HTTP header exceeds capture bound"); }
                if self.header.ends_with(b"\r\n\r\n") {
                    let text=String::from_utf8_lossy(&self.header); let mut lines=text.split("\r\n");
                    let first=lines.next().unwrap_or_default().to_owned();
                    let headers:Vec<_>=lines.filter_map(|line|line.split_once(':')).filter(|(key,_)|["upgrade","connection","sec-websocket-version","sec-websocket-extensions","sec-websocket-protocol"].contains(&key.to_ascii_lowercase().as_str())).map(|(k,v)|(k.to_ascii_lowercase(),v.trim().to_owned())).collect();
                    events.push(json!({"kind":"http_upgrade","start_line":first,"allowlisted_headers":headers}));
                    self.header.clear(); self.upgraded=true;
                }
                continue;
            }
            if self.remaining>0 { self.remaining-=1; continue; }
            self.frame.push(byte);
            if self.frame.len()<2 { continue; }
            let short=self.frame[1]&0x7f; let ext=match short {126=>2,127=>8,_=>0};
            let mask=if self.frame[1]&0x80!=0 {4}else{0}; let total=2+ext+mask;
            if self.frame.len()<total {continue;}
            let payload=match short {126=>u16::from_be_bytes([self.frame[2],self.frame[3]]) as u64,127=>u64::from_be_bytes(self.frame[2..10].try_into().unwrap()),_=>short as u64};
            if payload>16*1024*1024 {return Err("WS frame exceeds capture bound");}
            events.push(json!({"kind":"ws_frame","opcode":self.frame[0]&15,"fin":self.frame[0]&0x80!=0,"masked":mask!=0,"payload_bytes":payload,"header_bytes":total}));
            self.remaining=payload; self.frame.clear();
        }
        Ok(events)
    }
    fn pending(&self)->usize {self.header.len()+self.frame.len()}
}

#[derive(Clone,Copy)]
pub enum Inspect { TlsFiltered, WebSocket, Raw }
#[derive(Default)]
pub struct Counters { pub accepted:AtomicU64,pub rejected:AtomicU64,pub upstream:AtomicU64,pub active:AtomicUsize,pub peak:AtomicUsize,pub up_bytes:AtomicU64,pub down_bytes:AtomicU64,pub errors:AtomicU64 }
impl Counters {
    pub fn value(&self)->Value {json!({"accepted":self.accepted.load(Ordering::SeqCst),"rejected":self.rejected.load(Ordering::SeqCst),"upstream_connections":self.upstream.load(Ordering::SeqCst),"active_connections":self.active.load(Ordering::SeqCst),"peak_connections":self.peak.load(Ordering::SeqCst),"up_bytes":self.up_bytes.load(Ordering::SeqCst),"down_bytes":self.down_bytes.load(Ordering::SeqCst),"capture_errors":self.errors.load(Ordering::SeqCst)})}
}
struct Active(Arc<Counters>);
impl Active {fn new(c:Arc<Counters>)->Self {let n=c.active.fetch_add(1,Ordering::SeqCst)+1;c.peak.fetch_max(n,Ordering::SeqCst);Self(c)}}
impl Drop for Active {fn drop(&mut self){self.0.active.fetch_sub(1,Ordering::SeqCst);}}

pub struct Gateway { pub address: SocketAddr, pub counters:Arc<Counters>, enabled:Arc<AtomicBool>, upstream:Arc<AtomicU16>, epoch:watch::Sender<u64>, task:Option<JoinHandle<()>> }
impl Gateway {
    pub async fn start(port:u16,upstream:u16,inspect:Inspect,evidence:Evidence)->Self {
        let listener=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port)).await.expect("isolated gateway port unavailable; never replace another listener");
        let address=listener.local_addr().unwrap(); let counters=Arc::new(Counters::default()); let c=counters.clone();
        let enabled=Arc::new(AtomicBool::new(true));let allow=enabled.clone();let (epoch,epoch_rx)=watch::channel(0u64);
        let upstream=Arc::new(AtomicU16::new(upstream));let target=upstream.clone();
        let task=tokio::spawn(async move {
            let permits=Arc::new(Semaphore::new(MAX_CONNECTIONS));let mut tasks=JoinSet::new();let mut id=0u64;
            loop {tokio::select! {
                result=listener.accept()=>{
                    let (socket,_)=result.unwrap();id+=1;
                    let Ok(permit)=permits.clone().try_acquire_owned() else {c.rejected.fetch_add(1,Ordering::SeqCst);continue;};
                    if !allow.load(Ordering::SeqCst) {c.rejected.fetch_add(1,Ordering::SeqCst);continue;}
                    c.accepted.fetch_add(1,Ordering::SeqCst);let c=c.clone();let ev=evidence.clone();let mut cancel=epoch_rx.clone();cancel.borrow_and_update();let connection=id;let upstream=target.load(Ordering::SeqCst);
                    tasks.spawn(async move {let _permit=permit;let _active=Active::new(c.clone());
                        tokio::select! { result=forward(socket,upstream,inspect,ev.clone(),c.clone(),connection)=>{if let Err(error)=result {ev.event(json!({"kind":"connection_closed","connection":connection,"reason":error.to_string()}));}}, _=cancel.changed()=>{} }
                    });
                },
                result=tasks.join_next(),if !tasks.is_empty()=>{if let Some(Err(error))=result {panic!("capture task failed: {error}");}}
            }}
        });
        Self{address,counters,enabled,upstream,epoch,task:Some(task)}
    }
    pub fn cut(&self) {self.enabled.store(false,Ordering::SeqCst);self.epoch.send_modify(|v|*v+=1);}
    pub fn resume(&self) {self.enabled.store(true,Ordering::SeqCst);}
    pub fn switch_upstream(&self,port:u16){self.upstream.store(port,Ordering::SeqCst);}
    pub async fn stop(&mut self) {self.cut();if let Some(task)=self.task.take(){task.abort();let _=task.await;} timeout(Duration::from_secs(3),async{while self.counters.active.load(Ordering::SeqCst)!=0 {tokio::task::yield_now().await;}}).await.expect("gateway tasks leaked after cancellation");}
}
impl Drop for Gateway {fn drop(&mut self){self.cut();if let Some(task)=self.task.take(){task.abort();}}}

struct Observer {tls:TlsDissector,ws:WsDissector,inspect:Inspect,failed:bool}
impl Observer {
    fn new(inspect:Inspect)->Self {Self{tls:TlsDissector::default(),ws:WsDissector::default(),inspect,failed:false}}
    fn feed(&mut self, bytes:&[u8],ev:&Evidence,c:&Counters,id:u64,direction:&str)->std::io::Result<()> {
        let result=match self.inspect {Inspect::TlsFiltered=>self.tls.feed(bytes),Inspect::WebSocket=>self.ws.feed(bytes),Inspect::Raw=>Ok(Vec::new())};
        match result {Ok(events)=>{for mut value in events {value["connection"]=json!(id);value["direction"]=json!(direction);ev.event(value);}Ok(())},Err(reason)=>{self.failed=true;c.errors.fetch_add(1,Ordering::SeqCst);ev.event(json!({"kind":"capture_error","connection":id,"direction":direction,"reason":reason}));Err(std::io::Error::new(std::io::ErrorKind::InvalidData,reason))}}
    }
    fn finish(&self,ev:&Evidence,id:u64,direction:&str) {let n=match self.inspect{Inspect::TlsFiltered=>self.tls.pending(),Inspect::WebSocket=>self.ws.pending(),Inspect::Raw=>0};if n>0 {ev.event(json!({"kind":"partial_record_at_close","connection":id,"direction":direction,"buffered_bytes":n,"parser_failed":self.failed}));}}
}

async fn forward(mut client:TcpStream,upstream:u16,inspect:Inspect,ev:Evidence,c:Arc<Counters>,id:u64)->std::io::Result<()> {
    client.set_nodelay(true)?;let mut prefix=Vec::new();let mut up_observer=Observer::new(inspect);
    if matches!(inspect,Inspect::TlsFiltered) {
        let allowed=timeout(Duration::from_secs(5),async {
            let mut parser=TlsDissector::default();
            loop {
                let mut bytes=[0u8;2048];let n=client.read(&mut bytes).await.map_err(|_|"client read")?;
                if n==0{return Err("client EOF before hello");}if prefix.len()+n>MAX_HELLO+512{return Err("bounded hello prefix exceeded");}
                prefix.extend_from_slice(&bytes[..n]);
                let events=parser.feed(&bytes[..n])?;
                if let Some(hello)=events.iter().find(|e|e["kind"]=="client_hello") {
                    if hello["supported_versions"].as_array().unwrap().iter().any(|v|v==772) && hello["sni"].as_array().unwrap().iter().any(|v|v=="localhost") && hello["alpn_offered"].as_array().unwrap().iter().any(|v|v=="http/1.1") {return Ok(());}return Err("TLS1.3/SNI/ALPN filter rejected hello");
                }
            }
        }).await;
        if !matches!(allowed,Ok(Ok(()))) {c.rejected.fetch_add(1,Ordering::SeqCst);ev.event(json!({"kind":"filter_reject","connection":id,"prefix_bytes":prefix.len()}));return Ok(());}
    }
    let mut server=timeout(Duration::from_secs(5),TcpStream::connect((std::net::Ipv4Addr::LOCALHOST,upstream))).await??;
    server.set_nodelay(true)?;c.upstream.fetch_add(1,Ordering::SeqCst);
    if !prefix.is_empty(){up_observer.feed(&prefix,&ev,&c,id,"up")?;server.write_all(&prefix).await?;c.up_bytes.fetch_add(prefix.len() as u64,Ordering::SeqCst);}
    let (cr,cw)=client.into_split();let (sr,sw)=server.into_split();
    // Any side closing ends its sibling; no orphan half-open copier.
    tokio::select! {
        result=pump(cr,sw,up_observer,ev.clone(),c.clone(),id,"up")=>result,
        result=pump(sr,cw,Observer::new(inspect),ev,c,id,"down")=>result,
    }
}
async fn pump<R:AsyncRead+Unpin,W:AsyncWrite+Unpin>(mut r:R,mut w:W,mut observer:Observer,ev:Evidence,c:Arc<Counters>,id:u64,direction:&str)->std::io::Result<()> {
    let mut bytes=[0u8;8192];
    loop {let n=r.read(&mut bytes).await?;if n==0 {observer.finish(&ev,id,direction);w.shutdown().await?;return Ok(());}
        observer.feed(&bytes[..n],&ev,&c,id,direction)?;
        w.write_all(&bytes[..n]).await?;
        let counter=if direction=="up"{&c.up_bytes}else{&c.down_bytes};counter.fetch_add(n as u64,Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hello()->Vec<u8>{
        let mut extensions=Vec::new();
        for (typ,data) in [(0u16,[vec![0,12,0,0,9],b"localhost".to_vec()].concat()),(16,vec![0,9,8,b'h',b't',b't',b'p',b'/',b'1',b'.',b'1']),(43,vec![2,3,4]),(10,vec![0,2,0,29])] {extensions.extend(typ.to_be_bytes());extensions.extend((data.len() as u16).to_be_bytes());extensions.extend(data);}
        let mut body=vec![3,3];body.extend([0;32]);body.extend([0,0,2,0x13,1,1,0]);body.extend((extensions.len() as u16).to_be_bytes());body.extend(extensions);
        let mut h=vec![1,0,(body.len()>>8) as u8,body.len() as u8];h.extend(body);
        let mut result=vec![22,3,1,(h.len()>>8) as u8,h.len() as u8];result.extend(h);result
    }
    #[test]
    fn tls_records_reassemble_every_split_and_coalescing(){let bytes=hello();for split in 0..=bytes.len(){let mut parser=TlsDissector::default();let mut result=parser.feed(&bytes[..split]).unwrap();result.extend(parser.feed(&bytes[split..]).unwrap());assert_eq!(result.len(),2);assert_eq!(result[1]["sni"][0],"localhost");assert_eq!(result[1]["alpn_offered"][0],"http/1.1");assert_eq!(parser.pending(),0);}let mut parser=TlsDissector::default();let data=[bytes,vec![23,3,3,0,3,0,0,0]].concat();assert_eq!(parser.feed(&data).unwrap().len(),3);}
    #[test]
    fn tls_records_reject_oversize_raw_and_malformed_hello(){assert!(TlsDissector::default().feed(&[22,3,3,255,255]).is_err());assert!(TlsDissector::default().feed(b"GET / HTTP/1.1").is_err());let bytes=hello();let mut parser=TlsDissector::default();parser.feed(&bytes[..bytes.len()-1]).unwrap();assert!(parser.pending()>0);assert!(client_hello(&[3,3]).is_err());}
    #[test]
    fn websocket_headers_and_payload_are_bounded_and_not_retained(){let mut p=WsDissector::default();let mut bytes=b"GET /me55/transport/v1 HTTP/1.1\r\nUpgrade: websocket\r\nCookie: secret-test-only\r\n\r\n".to_vec();bytes.extend([0x82,0x83,1,2,3,4,9,9,9,0x89,0]);let events=p.feed(&bytes).unwrap();assert_eq!(events.len(),3);assert_eq!(events[1]["payload_bytes"],3);assert_eq!(events[2]["opcode"],9);assert!(!serde_json::to_string(&events).unwrap().contains("secret-test-only"));assert_eq!(p.pending(),0);}
    #[tokio::test]
    async fn bounded_gateway_rejects_raw_before_upstream_and_cancels_all_tasks(){let dir=tempfile::tempdir().unwrap();let ev=Evidence::new(&dir.path().join("events.jsonl"));let upstream=TcpListener::bind("127.0.0.1:0").await.unwrap();let mut gate=Gateway::start(0,upstream.local_addr().unwrap().port(),Inspect::TlsFiltered,ev).await;let mut raw=TcpStream::connect(gate.address).await.unwrap();raw.write_all(b"raw synthetic non TLS").await.unwrap();let mut reply=[0;1];assert_eq!(timeout(Duration::from_secs(2),raw.read(&mut reply)).await.unwrap().unwrap(),0);assert_eq!(gate.counters.upstream.load(Ordering::SeqCst),0);
        let mut clients=Vec::new();for _ in 0..MAX_CONNECTIONS+3{clients.push(TcpStream::connect(gate.address).await.unwrap());}tokio::time::sleep(Duration::from_millis(100)).await;assert!(gate.counters.active.load(Ordering::SeqCst)<=MAX_CONNECTIONS);assert!(gate.counters.rejected.load(Ordering::SeqCst)>=4);gate.stop().await;assert_eq!(gate.counters.active.load(Ordering::SeqCst),0);assert!(gate.counters.peak.load(Ordering::SeqCst)<=MAX_CONNECTIONS);}
    #[tokio::test]
    async fn filtered_gateway_forwards_complete_allowed_hello_only(){let dir=tempfile::tempdir().unwrap();let ev=Evidence::new(&dir.path().join("events.jsonl"));let upstream=TcpListener::bind("127.0.0.1:0").await.unwrap();let mut gate=Gateway::start(0,upstream.local_addr().unwrap().port(),Inspect::TlsFiltered,ev).await;let mut client=TcpStream::connect(gate.address).await.unwrap();let bytes=hello();client.write_all(&bytes[..10]).await.unwrap();assert!(timeout(Duration::from_millis(30),upstream.accept()).await.is_err());client.write_all(&bytes[10..]).await.unwrap();let (mut accepted,_)=timeout(Duration::from_secs(2),upstream.accept()).await.unwrap().unwrap();let mut received=vec![0;bytes.len()];accepted.read_exact(&mut received).await.unwrap();assert_eq!(received,bytes);assert_eq!(gate.counters.upstream.load(Ordering::SeqCst),1);gate.stop().await;}
}
