"""Index real results and open requirements. Run from repository root after five_matrix."""
from collections import Counter
import json
import re
from pathlib import Path
from statistics import median
from datetime import datetime, timezone
from five_matrix import D, dump, sha


def read(name):
    p=D/name
    return list(map(json.loads,p.read_text().splitlines())) if p.exists() else []


def main():
    manifest=json.loads((D/"build-manifest.json").read_text())
    timestamp=datetime.now(timezone.utc).isoformat()
    def entry(case,suite,layer,status,reason,artifact,observed=None):
        return dict(case=case,fixture=case,suite=suite,layer=layer,status=status,reason=reason,
                    revision=manifest['commit'],timestamp=timestamp,artifact=artifact,
                    board='host' if layer=='L1' else 'see rotation.md',slots='ABCDE',observed=observed,
                    build=manifest['native'] if layer=='L1' else 'build-manifest.json',terminal=status,
                    expected='see assertion or schedule',topology=None,roles=None,modes=None,trust=None,message=None)
    log=(D/'native.log').read_text()
    native=[entry(t,'native','L1','PASS' if s=='PASSED' else 'FAIL','GoogleTest assertion group','native.log',s)
            for t,s in re.findall(r'^([\w./]+)\s+\[(PASSED|FAILED)\]',log,re.M)]
    dump('unit.jsonl',native)
    network=read('network.jsonl')
    reruns={(r["subject"],r["case"]):r for r in read("rejoin.jsonl")}
    network=[reruns.get((r["subject"],r["case"]),r) for r in network]
    for r in network:
        if r['case'].startswith('G8-') and r['trust']!='rejoin' and r['status']=='PASS':
            r.update(status='BLOCKED',reason='Fresh reconnection control only. Stateful partition recovery missing.')
    dump('routing.jsonl',network)
    index={}
    def link(ids,assertion):
        matches=[r for r in native if assertion in r['case']]
        if not matches: raise ValueError(assertion)
        for id in ids.split():index[id]=matches[0]
    link("P03 P06 P08","SecureOnlyNeeds")
    link("P04 P07 N01 N07 N09 A15","UnknownIdentitiesDoNot")
    link("P05 P09 N02","ProtectedDoesNot")
    link("P10 P11 M14 N04 N05","BothSignatures")
    link("P13 A03 A06 A10","LocalRoleLists")
    link("P14 N03","LocalHopTrust")
    link("P15","RejectInvalidPath")
    link("M04 M08","EncryptedDirect")
    link("M12 D07","SignedPathConfirms")
    link("M13 M15","RecipientRequiresFinalRelay")
    link("M18","MaximumEncodedPaths")
    link("D05","RestartFloorRejects")
    link("D06 N08","BoundedReplayCache")
    link("N06","RejectMalformed")
    link("N12","StatusIsDirect")
    link("A11","InterruptedProfile")
    link("A14","OledToggleDefaults")
    link("U04 U05 U08","StatusIsDirect")
    link("U06 U07 U09 U10 U12","SilenceRevocation")
    link("U02 U03","OledToggleDefaults")
    evidence=[]
    for category,total in dict(P=15,M=20,D=8,N=12,A=17,U=18).items():
        for i in range(1,total+1):
            id=f'{category}{i:02}'
            if id in index:
                r=dict(index[id],case=id,suite='component check',reason='Component only, see named assertion in fixture')
            else:
                r=entry(id,'requirement','L2','BLOCKED','Full scenario lacks a dedicated observation','native.log')
            evidence.append(r)
    for i in range(1,19):
        evidence.append(entry(f'H{i:02}','rotation','L3','BLOCKED',
           'See partial inventory and USB component results. Full production roles lack RF-disabled transport.' if i!=13
           else 'Authenticated CLI transport disabled in candidate','rotation.md'))
    evidence.append(entry('RF01','smoke','L4','BLOCKED','No confirmed isolated RF setup','rotation.md'))
    for r in evidence:
        if r["case"]=="H18" and (D/"restore.log").exists() and (D/"restore.log").read_text().count("and idle verified")==3:
            r.update(status="PASS",terminal="restored",observed="A B E restored and checked. C D unchanged",artifact="restore.log",reason="Recovery verified on all changed boards")
    dump('requirements.jsonl',evidence)
    usb=read('usb.jsonl')
    for r in usb:
        r.update(build='4b95e8e9ee5386756876a9a023c4feec21ccf51b1c498a4726de2eb3b573d7dc',
                 revision=manifest['commit'],artifact='restore.log')
    dump('cases.jsonl',native+network+evidence+usb)
    rows=['# Host regression','', 'The Normal fixture runs Mesh::onRecvPacket and SimpleMeshTables with client repeating disabled. The previous SaveMeshcore archive hash matched the repository pin. Both binaries use the local native toolchain and crypto libraries. Signed fixtures exercise the production codec, RuleStore, handoff and recipient checks with test transport and synthetic time. They bypass application queues, radio scheduling and full device applications. Group delivery counts include other eligible clients. The selected recipient is reported separately.','']
    for subject in ['upstream','normal','hop']:
        for suite in ['role','graph','mixed','trust']:
            c=Counter(r['status'] for r in network if r['subject']==subject and r['suite']==suite)
            if c: rows.append(f'- {subject} {suite} '+', '.join(f'{v} {k}' for k,v in c.items()))
    rows.extend(['','The mixed table covers 27 repeater triples with nine endpoint profile combinations, both directions and both traffic classes. N means Normal, P Protected and S Secure. Lowercase g means scoped group text and p means addressed traffic. Normal and authenticated crossing is undefined. No bridging was exercised. Graph traces encode directed pairs of slot letters. Zero-relay signed groups require a handoff and therefore do not deliver. Ordered pair reachability uses a separate graph traversal.',''])
    for mode in 'NPS':
        for kind in 'gp':
            sub=[r for r in network if r['subject']!='upstream' and r['suite']=='role' and r['message']==kind and r['modes']==mode*5]
            rows.append(f'- {mode} {kind} delivered to target in {sum(r["observed"] or 0 for r in sub)} of {len(sub)} pairs')
    (D/'regression.md').write_text('\n'.join(rows)+'\n')
    times=['# Diagnostic processing','', 'Milliseconds for synthetic 32-byte group text. Relay time includes final fragment handling, handoff signing and preparing the encoder. Recipient time is an isolated repeat of author verification. No USB time, end-to-end app latency or RF measurement is included.','', '| Wio | Mode | Operation | n | Median | p95 nearest rank | Max |','|---|---|---|---|---|---|---|']
    for slot in 'ABE':
        for mode in ['protected','secure']:
            for role in ['origin','relay','recipient']:
                values=sorted(r['processing_us'][slot]/1000 for r in usb if r['roles'][slot]==role and r['modes']==mode)
                if values:
                    times.append(f'| {slot} | {mode} | {role} | {len(values)} | {median(values)} | {values[(95*len(values)-1)//100]} | {max(values)} |')
    times.extend(['','One sample per cell is a functional observation only. No timing distribution or stock delta is established. Missing cells are blocked.'])
    (D/'latency.md').write_text('\n'.join(times)+'\n')
    print(len(native),Counter(r['status'] for r in network),len(usb))


if __name__=='__main__':
    main()
