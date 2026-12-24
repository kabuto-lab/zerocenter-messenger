//! HC09 native measurement fixture. Long tests are opt-in and are not CI smoke tests.
//! Use ops/https/run-measurements.ps1; all profiles/keys are disposable and unexported.
#![cfg(feature = "https-transport")]
#[path = "support/https_measurements_capture.rs"]
mod capture;
#[path = "support/client_hello.rs"]
mod client_hello;

use capture::{Evidence, Gateway, Inspect};
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use rcgen::{BasicConstraints,CertificateParams,ExtendedKeyUsagePurpose,IsCa,KeyPair,KeyUsagePurpose};
use serde_json::json;
use sha2::{Digest,Sha256};
use std::{fs,net::TcpListener,path::{Path,PathBuf},process::{Child,Command,Stdio},sync::atomic::Ordering,time::{Duration,Instant}};
use tokio::{sync::{mpsc,oneshot,Mutex},time::{sleep,timeout}};
use ME55_messenger::{core::{GuiEvent,MessageDto,ContactDto},crypto::keyring::DekSource,network::{https_transport::DEFAULT_WSS_PATH,TransportPolicy},storage::{DeliverySnapshot,DeliveryState},Config,Identity,NodeCommand,P2PNode,ProfileLock};

const QUERY:Duration=Duration::from_secs(10);
const NETWORK:Duration=Duration::from_secs(90);
const POLL:Duration=Duration::from_millis(5);
const DEK:[u8;32]=[109;32];
fn free_port()->u16 {TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}
fn raw(port:u16,peer:PeerId)->Multiaddr {Multiaddr::empty().with(Protocol::Ip4([127,0,0,1].into())).with(Protocol::Tcp(port)).with(Protocol::P2p(peer))}
fn wss(port:u16,peer:PeerId)->Multiaddr {Multiaddr::empty().with(Protocol::Dns4("localhost".into())).with(Protocol::Tcp(port)).with(Protocol::Wss(DEFAULT_WSS_PATH.into())).with(Protocol::P2p(peer))}
fn ws(port:u16)->Multiaddr {Multiaddr::empty().with(Protocol::Ip4([127,0,0,1].into())).with(Protocol::Tcp(port)).with(Protocol::Ws(DEFAULT_WSS_PATH.into()))}

struct Tls {ca:Vec<u8>,cert:String,key:String}
impl Tls {
    fn new()->Self {let root_key=KeyPair::generate().unwrap();let mut params=CertificateParams::new(Vec::<String>::new()).unwrap();params.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);params.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];let root=params.self_signed(&root_key).unwrap();let key=KeyPair::generate().unwrap();let mut params=CertificateParams::new(vec!["localhost".into()]).unwrap();params.key_usages=vec![KeyUsagePurpose::DigitalSignature];params.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];let leaf=params.signed_by(&key,&root,&root_key).unwrap();Self{ca:root.der().to_vec(),cert:leaf.pem(),key:key.serialize_pem()}}
    fn client(&self,port:u16)->reqwest::Client {reqwest::Client::builder().no_proxy().http1_only().tls_built_in_root_certs(false).add_root_certificate(reqwest::Certificate::from_der(&self.ca).unwrap()).min_tls_version(reqwest::tls::Version::TLS_1_3).max_tls_version(reqwest::tls::Version::TLS_1_3).resolve("localhost",([127,0,0,1],port).into()).redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(5)).build().unwrap()}
}

/// Options of the run, the same for both nodes. Unset: the released behaviour.
fn metadata()->ME55_messenger::core::MetadataPrivacy {std::env::var("ME55_MEASUREMENT_METADATA").ok().filter(|v|!v.is_empty()).map(|v|v.parse().unwrap()).unwrap_or_default()}
/// `1`: the server also keeps offline messages and the client polls it, as in a real installation.
fn with_keeper()->bool {std::env::var("ME55_MEASUREMENT_KEEPER").as_deref()==Ok("1")}

/// Cold connections of a short run, for connect times without the long idle.
fn cold()->usize {std::env::var("ME55_MEASUREMENT_COLD").ok().map_or(2,|v|v.parse().unwrap())}

struct Node {peer:PeerId,dir:tempfile::TempDir,tx:mpsc::Sender<NodeCommand>,events:Mutex<mpsc::Receiver<(String,Instant)>>,task:Option<tokio::task::JoinHandle<()>>,event_task:tokio::task::JoinHandle<()>}
impl Drop for Node {fn drop(&mut self){if let Some(task)=self.task.take(){task.abort();}self.event_task.abort();}}
impl Node {
    async fn start(tls:&Tls,policy:TransportPolicy,server:Option<(u16,u16)>)->Self {Self::start_with(tls,policy,server,Vec::new()).await}
    async fn start_with(tls:&Tls,policy:TransportPolicy,server:Option<(u16,u16)>,keepers:Vec<String>)->Self {
        let dir=tempfile::tempdir().unwrap();let identity=Identity::generate();let peer=identity.peer_id();
        let strict=policy==TransportPolicy::HttpsOnly;
        let config=Config{profile:"hc09-synthetic".into(),data_dir:dir.path().into(),listen_port:server.map(|(port,_)|port).unwrap_or(0),use_default_bootstraps:false,disable_mdns:true,relay_only:true,enable_relay_server:server.is_some(),enable_mailbox_keeper:server.is_some()&&with_keeper(),mailbox_keepers:keepers,metadata:metadata(),transport_policy:policy,https_lab_ports:true,https_lab_trust_ders:vec![tls.ca.clone()],https_ingress_listen:server.filter(|_|strict).map(|(backend,_)|ws(backend).to_string()),https_external_addrs:server.filter(|_|strict).map(|(_,public)|vec![wss(public,peer).to_string()]).unwrap_or_default(),..Config::default()};
        let lock=ProfileLock::acquire(dir.path()).unwrap();
        let mut node=P2PNode::new(config,identity,DEK,DekSource::Ephemeral,lock).await.unwrap();node.start().await.unwrap();
        let (event_tx,mut event_rx)=mpsc::channel(32);let (observed_tx,observed_rx)=mpsc::channel(32);node.set_gui_event_sender(event_tx);
        let event_task=tokio::spawn(async move{while let Some(event)=event_rx.recv().await{if let GuiEvent::DmReceived{peer}=event{observed_tx.send((peer,Instant::now())).await.unwrap();}}});
        let (tx,rx)=mpsc::channel(32);let task=tokio::spawn(async move{node.run_with_commands(rx).await.unwrap();});
        Self{peer,dir,tx,events:Mutex::new(observed_rx),task:Some(task),event_task}
    }
    async fn command(&self,command:NodeCommand){timeout(QUERY,self.tx.send(command)).await.unwrap().unwrap();}
    async fn peers(&self)->Vec<PeerId>{let(tx,rx)=oneshot::channel();self.command(NodeCommand::QueryConnectedPeers(tx)).await;timeout(QUERY,rx).await.unwrap().unwrap()}
    async fn connection(&self,peer:PeerId,present:bool){timeout(NETWORK,async{loop{if self.peers().await.contains(&peer)==present{return;}sleep(POLL).await;}}).await.expect("expected peer connection state deadline");}
    async fn connect(&self,address:Multiaddr,peer:PeerId)->Duration{let start=Instant::now();self.command(NodeCommand::Connect(address)).await;self.connection(peer,true).await;start.elapsed()}
    async fn contact(&self,peer:PeerId){let(tx,rx)=oneshot::channel();self.command(NodeCommand::AddContact{peer_id:peer,alias:Some("HC09 synthetic".into()),reply:tx}).await;timeout(QUERY,rx).await.unwrap().unwrap().unwrap();}
    async fn latest(&self,peer:PeerId)->MessageDto{let(tx,rx)=oneshot::channel();self.command(NodeCommand::QueryContacts(tx)).await;let contacts:Vec<ContactDto>=timeout(QUERY,rx).await.unwrap().unwrap();contacts.into_iter().find(|c|c.peer_id==peer.to_string()).unwrap().latest_message.unwrap()}
    async fn delivery(&self,id:i64)->DeliverySnapshot{let(tx,rx)=oneshot::channel();self.command(NodeCommand::QueryDeliveryStatus(id,tx)).await;timeout(QUERY,rx).await.unwrap().unwrap().unwrap().unwrap()}
    async fn send(&self,peer:PeerId,text:&str)->(i64,Instant){let begin=Instant::now();let(tx,rx)=oneshot::channel();self.command(NodeCommand::SendStored(peer,text.to_owned(),tx)).await;let outbox=timeout(QUERY,rx).await.unwrap().unwrap().unwrap();let latest=self.latest(peer).await;assert!(latest.is_own && latest.content==text);assert_eq!(self.delivery(latest.id).await.outbox_id,outbox);(latest.id,begin)}
    async fn commit(&self,peer:PeerId)->Instant{let mut events=self.events.lock().await;let(sender,at)=timeout(NETWORK,events.recv()).await.expect("recipient durable commit notification deadline").unwrap();assert_eq!(sender,peer.to_string());at}
    async fn ack(&self,id:i64)->(Instant,DeliverySnapshot){timeout(NETWORK,async{loop{let state=self.delivery(id).await;if state.state==DeliveryState::Acknowledged{return(Instant::now(),state);}sleep(POLL).await;}}).await.expect("sender application ACK deadline")}
    async fn messages(&self,peer:PeerId)->Vec<MessageDto>{let(tx,rx)=oneshot::channel();self.command(NodeCommand::QueryMessages(peer,tx)).await;timeout(QUERY,rx).await.unwrap().unwrap()}
    fn db(&self)->rusqlite::Connection{let db=rusqlite::Connection::open_with_flags(self.dir.path().join("messages.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();db.busy_timeout(QUERY).unwrap();db}
    fn outbox_wire(&self)->(Vec<u8>,i64,i64){self.db().query_row("SELECT ciphertext,created_at,ttl FROM outbox WHERE is_wire_bytes=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap()}
    async fn stop(&mut self){if let Some(task)=self.task.take(){task.abort();let result=task.await;assert!(result.as_ref().err().map(|e|e.is_cancelled()).unwrap_or(true),"node task panicked");}self.event_task.abort();}
}

fn nginx_command(exe:&Path,dir:&Path)->Command{let mut c=Command::new(exe);c.arg("-p").arg(format!("{}/",dir.to_string_lossy().replace('\\',"/"))).args(["-c","nginx.conf"]).current_dir(dir);#[cfg(windows)]{use std::os::windows::process::CommandExt;c.creation_flags(0x08000000);}c}
struct Nginx {dir:tempfile::TempDir,child:Child,port:u16,evidence:PathBuf}
impl Nginx {
    async fn start(tls:&Tls,backend:u16,output:&Path,label:&str)->Self{
        let exe=PathBuf::from(std::env::var_os("ME55_NGINX_EXE").expect("ME55_NGINX_EXE must name native nginx"));assert!(exe.is_absolute()&&exe.is_file());
        let dir=tempfile::tempdir().unwrap();for folder in ["logs","temp"]{fs::create_dir(dir.path().join(folder)).unwrap();}
        fs::write(dir.path().join("leaf.pem"),&tls.cert).unwrap();fs::write(dir.path().join("leaf-key.pem"),&tls.key).unwrap();
        let ops=Path::new(env!("CARGO_MANIFEST_DIR")).join("ops/https");fs::write(dir.path().join("transport.conf"),fs::read_to_string(ops.join("nginx-transport.conf")).unwrap().replace("ME55_WS_PORT",&backend.to_string())).unwrap();fs::copy(ops.join("nginx-http-limits.conf"),dir.path().join("limits.conf")).unwrap();
        fs::create_dir(dir.path().join("site")).unwrap();for (name,bytes) in SITE {let body:Vec<u8>=(0..bytes).map(|_|rand::random::<u8>()).collect();fs::write(dir.path().join("site").join(name),body).unwrap();}
        let port=free_port();let config=format!(r#"daemon off;
master_process off;
worker_processes 1;
pid logs/nginx.pid;
error_log logs/error.log info;
events {{ worker_connections 256; }}
http {{
 log_format evidence escape=json '{{"tls":"$ssl_protocol","cipher":"$ssl_cipher","alpn":"$ssl_alpn_protocol","status":$status,"request":"$request","request_bytes":$request_length,"sent_bytes":$bytes_sent,"duration_seconds":$request_time}}';
 access_log logs/access.jsonl evidence;
 client_body_temp_path temp/client;
 proxy_temp_path temp/proxy;
 include limits.conf;
 client_header_buffer_size 1k;
 large_client_header_buffers 2 4k;
 client_header_timeout 3s;
 server {{
  listen 127.0.0.1:{port} ssl;
  server_name localhost;
  ssl_protocols TLSv1.3;
  ssl_certificate leaf.pem;
  ssl_certificate_key leaf-key.pem;
  ssl_session_cache off;
  ssl_session_tickets off;
  location / {{ return 200 "HC09 synthetic origin"; }}
  location /site/ {{ root .; }}
  include transport.conf;
 }}
}}
"#);fs::write(dir.path().join("nginx.conf"),config).unwrap();
        let evidence=output.join(label);fs::create_dir_all(&evidence).unwrap();let check=nginx_command(&exe,dir.path()).arg("-t").output().unwrap();fs::write(evidence.join("syntax.log"),[check.stdout,check.stderr].concat()).unwrap();assert!(check.status.success(),"nginx -t failed");
        let child=nginx_command(&exe,dir.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();let mut nginx=Self{dir,child,port,evidence};
        let client=tls.client(port);timeout(Duration::from_secs(15),async{loop{assert!(nginx.child.try_wait().unwrap().is_none(),"nginx exited during startup");if let Ok(response)=client.get(format!("https://localhost:{port}/")).send().await {assert_eq!(response.status(),200);break;}sleep(Duration::from_millis(100)).await;}}).await.expect("nginx did not start");nginx
    }
    fn pid(&self)->u32{self.child.id()}
    fn export(&self){for name in ["nginx.conf","transport.conf","limits.conf","logs/access.jsonl","logs/error.log"]{let path=self.dir.path().join(name);if path.exists(){fs::copy(path,self.evidence.join(Path::new(name).file_name().unwrap())).unwrap();}}}
}
impl Drop for Nginx {fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();self.export();}}

fn output()->PathBuf{let path=PathBuf::from(std::env::var_os("ME55_MEASUREMENT_DIR").expect("set a fresh ME55_MEASUREMENT_DIR; use run-measurements.ps1"));fs::create_dir_all(&path).unwrap();assert!(!path.join("events.jsonl").exists(),"never overwrite previous measurements");path}
fn phase(ev:&Evidence,output:&Path,name:&str){ev.phase(name);ev.flush();fs::write(output.join("progress.json"),serde_json::to_vec(&json!({"phase":name,"pid":std::process::id()})).unwrap()).unwrap();eprintln!("HC09 phase={name}");}
async fn barrier(output:&Path,nginx:Option<&Nginx>,gateway:&Gateway){fs::write(output.join("lab-ready.json"),serde_json::to_vec_pretty(&json!({"pid":std::process::id(),"nginx_pid":nginx.map(|n|n.pid()),"public_port":gateway.address.port(),"nginx_port":nginx.map(|n|n.port),"loopback_only":true})).unwrap()).unwrap();if std::env::var_os("ME55_MEASUREMENT_BARRIER").is_some(){timeout(Duration::from_secs(60),async{while !output.join("capture-release").exists(){sleep(Duration::from_millis(100)).await;}}).await.expect("capture barrier was not released within 60 seconds");}}

async fn message(from:&Node,to:&Node,text:&str,ev:&Evidence,index:i64){let(id,begin)=from.send(to.peer,text).await;let(committed,(acked,status))=tokio::join!(to.commit(from.peer),from.ack(id));let latest=to.latest(from.peer).await;assert!(!latest.is_own&&latest.content==text);assert_eq!(latest.expires_at,status.expires_at);ev.event(json!({"kind":"message","index":index,"plaintext_bytes":text.len(),"commit_us":committed.duration_since(begin).as_micros() as u64,"ack_us":acked.duration_since(begin).as_micros() as u64,"expires_at":status.expires_at,"poll_ms":5,"recipient_notification":"after durable commit and synthetic CLI output"}));}
fn payload(index:usize,bytes:usize)->String{let prefix=format!("HC09 synthetic {:03}: ",index);assert!(prefix.len()<=bytes);format!("{prefix}{}","x".repeat(bytes-prefix.len()))}

async fn run_measurement(strict:bool,cold:usize,messages:usize,idle:Duration,full:bool){
    let output=output();let ev=Evidence::new(&output.join("events.jsonl"));let tls=Tls::new();let mode=if strict{"wss"}else{"legacy"};let policy=if strict{TransportPolicy::HttpsOnly}else{TransportPolicy::Legacy};let backend=free_port();
    ev.event(json!({"kind":"manifest","schema":1,"mode":mode,"full_measurement":full,"cold_required":cold,"messages_required":messages,"idle_required_seconds":idle.as_secs(),"workload":"direct application hop, alternating directions, 32/256/1024/4096 bytes","clock":"std::time::Instant monotonic","tls_library":"rustls via pinned libp2p-websocket; exact Cargo.lock and source hashes in runner","dns_exception":"OS localhost resolution only","packet_capture":"external pktmon attempt; stream records are not packets","metadata_options":format!("{:?}",metadata()),"keeper_polled":with_keeper(),"browser_reference":"NOT_TESTED; no supplied reference and browsers prohibited","instrumentation":"bounded synchronous metadata JSONL writes; native process includes both nodes and capture tasks"}));
    let mut server=Node::start(&tls,policy,Some((backend,443))).await;
    let mut ws_gate=if strict{Some(Gateway::start(0,backend,Inspect::WebSocket,ev.clone()).await)}else{None};
    let mut nginx=if let Some(ws_gate)=ws_gate.as_ref(){Some(Nginx::start(&tls,ws_gate.address.port(),&output,"nginx-primary").await)}else{None};
    let target=nginx.as_ref().map(|n|n.port).unwrap_or(backend);let mut gate=Gateway::start(443,target,if strict{Inspect::TlsFiltered}else{Inspect::Raw},ev.clone()).await;
    barrier(&output,nginx.as_ref(),&gate).await;
    let endpoint=if strict{wss(443,server.peer)}else{raw(443,server.peer)};
    let keepers=if with_keeper(){vec![endpoint.to_string()]}else{Vec::new()};
    phase(&ev,&output,"cold_handshakes");let mut client=None;
    for index in 0..cold {let mut next=Node::start_with(&tls,policy,None,keepers.clone()).await;let elapsed=next.connect(endpoint.clone(),server.peer).await;ev.event(json!({"kind":"cold_handshake","index":index,"connect_us":elapsed.as_micros() as u64,"connection_observation_poll_ms":5}));if index+1==cold{client=Some(next);}else{next.stop().await;drop(next);sleep(Duration::from_millis(250)).await;}ev.flush();}
    let mut client=client.unwrap();client.contact(server.peer).await;server.contact(client.peer).await;
    phase(&ev,&output,"warmup");message(&client,&server,"HC09 synthetic warmup client",&ev,-2).await;message(&server,&client,"HC09 synthetic warmup server",&ev,-1).await;
    phase(&ev,&output,"messages");let before=gate.counters.value();ev.event(json!({"kind":"counter_snapshot","point":"messages_before","gateway":before}));
    for index in 0..messages {let text=payload(index,[32,256,1024,4096][index%4]);if index%2==0{message(&client,&server,&text,&ev,index as i64).await;}else{message(&server,&client,&text,&ev,index as i64).await;}if index%10==9{ev.flush();eprintln!("HC09 {mode} committed_and_acked={}/{}",index+1,messages);}}
    ev.event(json!({"kind":"counter_snapshot","point":"messages_after","gateway":gate.counters.value()}));
    phase(&ev,&output,"idle");let idle_begin=Instant::now();let idle_before=gate.counters.value();
    while idle_begin.elapsed()<idle{sleep(Duration::from_secs(5).min(idle.saturating_sub(idle_begin.elapsed()))).await;ev.event(json!({"kind":"idle_sample","idle_elapsed_ms":idle_begin.elapsed().as_millis() as u64,"gateway":gate.counters.value()}));ev.flush();}
    let idle_actual=idle_begin.elapsed();assert!(idle_actual>=idle);assert!(client.peers().await.contains(&server.peer),"idle transport disconnected");
    ev.event(json!({"kind":"idle_complete","actual_ms":idle_actual.as_millis() as u64,"before":idle_before,"after":gate.counters.value(),"application_messages_sent":0,"note":"TLS timing cannot identify encrypted libp2p ping; WS control opcode counts are separate"}));
    phase(&ev,&output,"post_idle");message(&client,&server,"HC09 synthetic after real idle",&ev,-3).await;
    // Physical connection cut + same public route switched to another native
    // ingress. Queue observations are read-only and export only wire hashes.
    phase(&ev,&output,"reconnect_ingress_switch");gate.cut();client.connection(server.peer,false).await;let text="HC09 synthetic queued through ingress switch";let(id,_) = client.send(server.peer,text).await;
    let original=timeout(NETWORK,async{loop{let count:i64=client.db().query_row("SELECT COUNT(*) FROM outbox WHERE is_wire_bytes=1",[],|r|r.get(0)).unwrap();if count==1{return client.outbox_wire();}sleep(POLL).await;}}).await.expect("queued immutable wire missing");
    sleep(Duration::from_secs(6)).await;assert_eq!(client.outbox_wire(),original,"retry changed wire/creation/TTL");
    let mut standby=if strict{Some(Nginx::start(&tls,ws_gate.as_ref().unwrap().address.port(),&output,"nginx-standby").await)}else{None};
    if let Some(standby)=standby.as_ref(){gate.switch_upstream(standby.port);}gate.resume();let reconnect=client.connect(endpoint,server.peer).await;let(_,(ack,status))=tokio::join!(server.commit(client.peer),client.ack(id));let _=ack;assert_eq!(status.expires_at,original.1+original.2);
    ev.event(json!({"kind":"reconnect","connect_us":reconnect.as_micros() as u64,"wire_sha256":hex::encode(Sha256::digest(&original.0)),"wire_bytes":original.0.len(),"expiry":status.expires_at,"same_queued_wire":true,"switched_native_ingress":strict}));
    phase(&ev,&output,"verification");let a=client.messages(server.peer).await;let b=server.messages(client.peer).await;assert_eq!(a.len(),messages+4);assert_eq!(b.len(),messages+4);
    for index in 0..messages{let text=payload(index,[32,256,1024,4096][index%4]);let ra:Vec<_>=a.iter().filter(|m|m.content==text).collect();let rb:Vec<_>=b.iter().filter(|m|m.content==text).collect();assert_eq!(ra.len(),1);assert_eq!(rb.len(),1);assert_eq!(ra[0].expires_at,rb[0].expires_at);assert_ne!(ra[0].is_own,rb[0].is_own);}
    for node in [&client,&server]{let pending:i64=node.db().query_row("SELECT COUNT(*) FROM outbox",[],|r|r.get(0)).unwrap();assert_eq!(pending,0);}
    let final_counters=gate.counters.value();assert_eq!(gate.counters.errors.load(Ordering::SeqCst),0);if let Some(ws_gate)=ws_gate.as_ref(){assert_eq!(ws_gate.counters.errors.load(Ordering::SeqCst),0);}
    client.stop().await;server.stop().await;sleep(Duration::from_millis(250)).await;gate.stop().await;if let Some(g)=ws_gate.as_mut(){g.stop().await;}drop(standby.take());drop(nginx.take());
    if strict {let mut count=0;for label in ["nginx-primary","nginx-standby"]{for line in fs::read_to_string(output.join(label).join("access.jsonl")).unwrap().lines(){let row:serde_json::Value=serde_json::from_str(line).unwrap();if row["status"]==101 {assert_eq!(row["tls"],"TLSv1.3");assert_eq!(row["alpn"],"http/1.1");count+=1;}}}assert!(count>=cold+1,"nginx missing actual upgraded session evidence");ev.event(json!({"kind":"nginx_tls_verified","upgrades":count,"tls":"TLSv1.3","alpn":"http/1.1"}));}
    ev.event(json!({"kind":"complete","mode":mode,"full_measurement":full,"cold_handshakes":cold,"measured_messages":messages,"history_rows_each":messages+4,"idle_actual_ms":idle_actual.as_millis() as u64,"gateway":final_counters,"outbox_rows_each":0,"all_application_assertions_passed":true}));phase(&ev,&output,"complete");
}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="opt-in real 30 cold /100 DM+ACK /900-second idle, no concurrent builds"]
async fn measure_wss_cold30_dm100_idle900(){run_measurement(true,30,100,Duration::from_secs(900),true).await;}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="opt-in identical legacy workload in a separate native process"]
async fn measure_legacy_cold30_dm100_idle900(){run_measurement(false,30,100,Duration::from_secs(900),true).await;}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="short fixture verification; never counts as HC09 full measurement"]
async fn smoke_wss_measurement_fixture(){run_measurement(true,cold(),4,Duration::from_secs(2),false).await;}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="short legacy fixture verification; never counts as HC09 full measurement"]
async fn smoke_legacy_measurement_fixture(){run_measurement(false,cold(),4,Duration::from_secs(2),false).await;}

/// One page of an ordinary site: the document, then style and script, then pictures.
const SITE:[(&str,usize);9]=[("page",28_000),("style",41_000),("script",118_000),("p1",16_000),("p2",23_000),("p3",37_000),("p4",52_000),("p5",74_000),("p6",9_000)];

/// The reference for traffic shape: somebody reads a site on the same nginx. The
/// page and the reading pauses are assumptions, not a recording of a browser.
async fn run_https_site(length:Duration){
    let output=output();let ev=Evidence::new(&output.join("events.jsonl"));let tls=Tls::new();let nginx=Nginx::start(&tls,free_port(),&output,"nginx-site").await;let mut gate=Gateway::start(443,nginx.port,Inspect::TlsFiltered,ev.clone()).await;
    ev.event(json!({"kind":"manifest","schema":1,"mode":"https-site","full_measurement":length>=Duration::from_secs(900),"workload":"synthetic visitor: 9 files per page over HTTP/1.1 keep-alive, 6 pictures in parallel, uniform 10..90 s between pages","page_bytes":SITE.iter().map(|(_,n)|n).sum::<usize>()}));
    let client=tls.client(443);let get=|name:&'static str|{let client=client.clone();async move{let body=client.get(format!("https://localhost/site/{name}")).send().await.unwrap().error_for_status().unwrap().bytes().await.unwrap();assert_eq!(body.len(),SITE.iter().find(|(n,_)|*n==name).unwrap().1);}};
    phase(&ev,&output,"idle");let begin=Instant::now();let mut pages=0u64;
    while begin.elapsed()<length {
        for name in ["page","style","script"]{get(name).await;}
        futures::future::join_all(["p1","p2","p3","p4","p5","p6"].map(get)).await;pages+=1;ev.flush();
        let pause=Duration::from_millis(10_000+rand::random::<u64>()%80_000);sleep(pause.min(length.saturating_sub(begin.elapsed()))).await;
    }
    ev.event(json!({"kind":"idle_complete","actual_ms":begin.elapsed().as_millis() as u64,"pages":pages,"after":gate.counters.value()}));
    gate.stop().await;drop(nginx);phase(&ev,&output,"complete");
}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="opt-in 900-second reference of an ordinary HTTPS site on local nginx"]
async fn measure_https_site_900(){run_https_site(Duration::from_secs(900)).await;}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="short verification of the site reference"]
async fn smoke_https_site(){run_https_site(Duration::from_secs(5)).await;}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="actual isolated TLS443 filter, native nginx required"]
async fn tls443_filter_rejects_raw_accepts_committed_wss_dm(){
    let output=output();let ev=Evidence::new(&output.join("events.jsonl"));let tls=Tls::new();let backend=free_port();let mut server=Node::start(&tls,TransportPolicy::HttpsOnly,Some((backend,443))).await;let mut ws_gate=Gateway::start(0,backend,Inspect::WebSocket,ev.clone()).await;let nginx=Nginx::start(&tls,ws_gate.address.port(),&output,"nginx-filter").await;let mut gate=Gateway::start(443,nginx.port,Inspect::TlsFiltered,ev.clone()).await;
    phase(&ev,&output,"raw_denied");let mut raw_client=Node::start(&tls,TransportPolicy::Legacy,None).await;raw_client.contact(server.peer).await;raw_client.command(NodeCommand::Connect(raw(443,server.peer))).await;let(id,_)=raw_client.send(server.peer,"HC09 synthetic raw must fail").await;
    timeout(Duration::from_secs(15),async{while gate.counters.rejected.load(Ordering::SeqCst)==0{sleep(POLL).await;}}).await.expect("raw peer never reached filter");sleep(Duration::from_millis(500)).await;assert!(!raw_client.peers().await.contains(&server.peer));assert_ne!(raw_client.delivery(id).await.state,DeliveryState::Acknowledged);assert!(server.messages(raw_client.peer).await.is_empty());assert_eq!(gate.counters.upstream.load(Ordering::SeqCst),0);raw_client.stop().await;
    phase(&ev,&output,"wss_allowed");let mut client=Node::start(&tls,TransportPolicy::HttpsOnly,None).await;client.contact(server.peer).await;server.contact(client.peer).await;client.connect(wss(443,server.peer),server.peer).await;message(&client,&server,"HC09 synthetic filter WSS works",&ev,0).await;assert!(gate.counters.upstream.load(Ordering::SeqCst)>0);
    ev.event(json!({"kind":"filter_complete","raw_noise_accepted":false,"raw_application_committed":false,"wss_application_committed_and_acked":true,"scope":"only this loopback application gateway; no operating-system egress isolation claimed","resolver_exception":"OS localhost resolution","gateway":gate.counters.value()}));client.stop().await;server.stop().await;gate.stop().await;ws_gate.stop().await;drop(nginx);ev.flush();
}
