#!/usr/bin/env python3
"""Isolated CLI load acceptance; never points clients at a public relay."""
import argparse,json,os,pathlib,re,shutil,subprocess,tempfile,time

p=argparse.ArgumentParser();p.add_argument('binary');p.add_argument('--mode',choices=['peer','ip'],default='peer');p.add_argument('--result',required=True);a=p.parse_args()
binary=str(pathlib.Path(a.binary).resolve());processes=[];handles=[];result={}
with tempfile.TemporaryDirectory(prefix='me55-relay-limit-') as temp:
    root=pathlib.Path(temp);root.chmod(0o700)
    env=os.environ.copy();env.update(XDG_DATA_HOME=str(root/'data'),RUST_LOG='ME55_messenger=debug')
    def start(name,*flags):
        log=root/(name+'.log');f=log.open('w',encoding='utf-8');handles.append(f)
        proc=subprocess.Popen([binary,'--profile',name,'--port','0','--daemon','--no-mdns','--no-default-bootstrap',*flags],env=env,stdout=f,stderr=subprocess.STDOUT)
        processes.append(proc);return proc,log
    def wait_log(proc,path,pattern):
        until=time.monotonic()+12
        while time.monotonic()<until:
            text=path.read_text(encoding='utf-8',errors='replace')
            found=re.search(pattern,text)
            if found:return found.group(1)
            assert proc.poll() is None,'test node exited'
            time.sleep(.05)
        raise AssertionError('test node startup timeout')
    try:
        if a.mode=='peer':
            seed,seed_log=start('identity-seed')
            wait_log(seed,seed_log,r'Peer ID: (12D3KooW\w+)')
            seed.terminate();seed.wait(timeout=5)
            identity=root/'data/ME55/identity-seed/identity.json'
        server,server_log=start('relay','--relay-server')
        peer=wait_log(server,server_log,r'Peer ID: (12D3KooW\w+)')
        port=wait_log(server,server_log,r'Listening on: /ip4/127\.0\.0\.1/tcp/([1-9]\d*)')
        relay=f'/ip4/127.0.0.1/tcp/{port}/p2p/{peer}'
        expected=2 if a.mode=='peer' else 60
        logs=[]
        for i in range(expected+1):
            name=f'client-{i}'
            if a.mode=='peer':
                directory=root/'data/ME55'/name;directory.mkdir(parents=True,mode=0o700)
                shutil.copy2(identity,directory/'identity.json')
            _,log=start(name,'--relay',relay);logs.append(log)
        deadline=time.monotonic()+50
        accepted=[];denied=False
        while time.monotonic()<deadline:
            accepted=[i for i,log in enumerate(logs) if 'Relay circuit listener active via' in log.read_text(encoding='utf-8',errors='replace')]
            denied='ReservationReqDenied' in server_log.read_text(encoding='utf-8',errors='replace')
            if len(accepted)>expected or (len(accepted)==expected and denied):break
            time.sleep(.1)
        result={'mode':a.mode,'clients':len(logs),'accepted':len(accepted),'expected':expected,'denial_observed':denied,'server_alive':server.poll() is None}
        if len(accepted)!=expected or not denied:
            result['diagnostics']=[{'client':i,'errors':[line for line in log.read_text(encoding='utf-8',errors='replace').splitlines() if any(word in line for word in ['WARN','ERROR','Listener failed'])][-2:]} for i,log in enumerate(logs)][:4]
        pathlib.Path(a.result).write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8');print(json.dumps(result),flush=True)
        assert len(accepted)==expected and denied and server.poll() is None,'relay quota acceptance failed'
    finally:
        for proc in processes:
            if proc.poll() is None:proc.terminate()
        for proc in processes:
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
        for f in handles:f.close()
