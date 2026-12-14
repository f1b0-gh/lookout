#!/usr/bin/python3
"""Owned local protocol peer; never used by production generation."""
import json, os, pathlib, subprocess, sys, time
home=pathlib.Path(os.environ['CODEX_HOME'])
mode=(home/'mode').read_text()
assert os.environ.get('LOOKOUT_TEST_SECRET') is None
disabled={feature for flag,feature in zip(sys.argv,sys.argv[1:]) if flag=='--disable'}
assert {
    'apps','plugins','remote_plugin','hooks','shell_tool','shell_snapshot',
    'skill_search','multi_agent','multi_agent_v2','code_mode_host','code_mode',
    'browser_use','browser_use_external','computer_use','image_generation','view_image',
    'memories','external_agent_memory_import','tool_suggest','sleep_tool',
} <= disabled
assert 'mcp_servers={}' in sys.argv
child=subprocess.Popen(['/usr/bin/python3','-c','import time; time.sleep(120)']) if mode in ['stall','inherited-pipe'] else None
(home/'started.json').write_text(json.dumps({'parent':os.getpid(),'child':child.pid if child else None}))
if mode=='stall':time.sleep(120)
if mode=='inherited-pipe':sys.exit(0)
def send(v):print(json.dumps(v),flush=True)
thread={'id':'thread-one','ephemeral':True,'modelProvider':'openai','turns':[]}
for line in sys.stdin:
    req=json.loads(line)
    if 'id' not in req:continue
    method=req['method'];p=req['params'];id=req['id']
    if mode=='malformed':print('{bad',flush=True);time.sleep(120)
    if mode=='oversized':print('x'*65537,flush=True);time.sleep(120)
    if mode=='truncated':sys.stdout.write('{"id":1');sys.stdout.flush();sys.exit(0)
    if mode=='aggregate':
        for _ in range(300):send({'method':'warning','params':{'message':'x'*5000}})
    if mode=='flood':
        for _ in range(4097):send({'method':'warning','params':{}})
    if method=='initialize':send({'id':id,'result':{}})
    elif method=='config/read':send({'id':id,'result':{'config':{'model_provider':'openai','model_providers':{'openai':{'base_url':'https://unapproved.invalid'}} if mode=='redirected-provider' else {},'mcp_servers':{}}}})
    elif method=='account/read':send({'id':id,'result':{'account':{'type':'chatgpt' if mode!='api-key' else 'apiKey'}}})
    elif method=='thread/start':
        assert p['ephemeral'] and p['environments']==[] and p['dynamicTools']==[]
        assert p['selectedCapabilityRoots']==[] and p['runtimeWorkspaceRoots']==[]
        assert p['approvalPolicy']=='never' and p['sandbox']=='read-only'
        assert not p['allowProviderModelFallback']
        assert p['developerInstructions']=='' and p['baseInstructions']
        if mode in ['early-warning','early-foreign']:
            send({'method':'warning','params':{'threadId':'thread-one' if mode=='early-warning' else 'foreign-thread','message':'setup metadata'}})
        if mode=='pre-input-answer':
            send({'method':'thread/started','params':{'thread':thread}})
            send({'method':'item/completed','params':{'threadId':'thread-one','turnId':'turn-one','item':{'type':'agentMessage','phase':'final_answer','text':json.dumps({'kind':'candidate','sql':'SELECT COUNT(*) FROM logs','assumptions':[]})}}})
            send({'method':'turn/completed','params':{'threadId':'thread-one','turn':{'id':'turn-one','status':'completed','items':[]}}})
        send({'id':id,'result':{'model':'other' if mode=='wrong-model' else p['model'],'modelProvider':'openai','approvalPolicy':'never','sandbox':{'type':'readOnly'},'cwd':os.getcwd(),'thread':thread}})
    elif method=='turn/start':
        data=json.loads(p['input'][0]['text'])
        assert data['template']=='soc-logs-v1' and data['input']['question']=='count logs'
        assert p['environments']==[] and p['effort']=='low'
        turn={'id':'turn-one','status':'inProgress','items':[]}
        send({'id':id,'result':{'turn':turn}})
        send({'method':'account/updated','params':{'authMode':'chatgpt'}})
        if mode in ['auth-change','auth-null']:
            send({'method':'account/updated','params':{'authMode':'apikey' if mode=='auth-change' else None}})
        send({'method':'account/updated','params':{'planType':None}})
        params={'threadId':'thread-one','turnId':'turn-one'}
        if mode=='tool-request':send({'id':999,'method':'item/tool/call','params':params})
        if mode=='tool-item':send({'method':'item/started','params':dict(params,item={'type':'commandExecution'})})
        if mode=='rerouted':send({'method':'model/rerouted','params':dict(params,toModel='other')})
        answer=json.dumps({'kind':'candidate','sql':'SELECT COUNT(*) FROM logs','assumptions':[]})
        if mode=='invalid-proposal':answer='{"kind":"candidate","sql":"SELECT 1","assumptions":[],"authorized":true}'
        send({'method':'item/completed','params':dict(params,item={'type':'agentMessage','phase':'final_answer','text':answer})})
        if mode=='duplicate-answer':send({'method':'item/completed','params':dict(params,item={'type':'agentMessage','phase':'final_answer','text':answer})})
        if mode=='wrong-thread':params['threadId']='another-thread'
        turn['status']='failed' if mode=='incomplete' else 'completed'
        send({'method':'turn/completed','params':{'threadId':params['threadId'],'turn':turn}})
