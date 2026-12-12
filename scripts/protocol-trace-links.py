"""Required per-request links for the finite mux-protocol-v1 diagnostic."""
from collections import defaultdict


def covered(rows, start, end, first='a', last='b'):
    cursor = start
    for r in sorted(rows,key=lambda r:(r[first],r[last])):
        lo,hi = max(start,r[first]),min(end,r[last])
        if hi <= lo: continue
        assert lo <= cursor, 'Missing metadata byte interval'
        cursor = max(cursor,hi)
    assert cursor >= end, 'Incomplete metadata byte interval'


def validate_links(report,roles,clocks,hello,coverage):
    result, = report['results']
    origin_ms = result['workload_start_unix_ns']/1e6
    index = {}; paths = {}; ledgers = {}; by_conn = {}
    for role,t in roles.items():
        idx = defaultdict(list); pidx = defaultdict(list); cidx = defaultdict(list)
        for e in t['events']:
            idx[e['conn'],e['stream'],e['event']].append(e)
            pidx[e['path'],e['event']].append(e)
            cidx[e['conn'],e['event']].append(e)
        index[role],paths[role],by_conn[role] = idx,pidx,cidx
        ledgers[role] = {c['conn']:c for c in t['connections']}

    def one(rows,label):
        assert len(rows)==1, f'Missing/ambiguous {label}: {len(rows)}'
        return rows[0]

    def stamp(role,e):
        return (e['t_ns']+clocks[role]['unix_minus_mono_ns'])/1e6-origin_ms

    def phase(role,path,name):
        return one(paths[role][path,name],f'{role} {name} path={path}')

    def io_rows(role,frame,name):
        return index[role][frame['conn'],frame['stream'],name]

    def boundary(sender,frame,receiver,received):
        for role,record in ((sender,frame),(receiver,received)):
            owner = hello[role][record['path']]
            assert (record['conn'],record['stream']) == (owner['conn'],owner['stream']), 'Core identity differs from HELLO stream'
        assert frame['path']==received['path']
        assert (frame['a'],frame['b'],frame['c'],frame['d'],frame['e']) == \
               (received['a'],received['b'],received['c'],received['d'],received['e'])
        lo,hi = frame['a'],frame['b']
        stages = {}
        for name in ('duplex_tx','mux_read','channel_send_begin','channel_send_end'):
            rows = [e for e in io_rows(sender,frame,name) if e['a']<hi and lo<e['b']]
            covered(rows,lo,hi)
            if name=='channel_send_end': assert all(e['c']==1 for e in rows), 'Unaccepted required record'
            stages[name] = [e['seq'] for e in rows]
        # Same producer task: read-begin -> read -> debit -> send-begin.
        debits = io_rows(sender,frame,'credit_debit')
        reads = io_rows(sender,frame,'mux_read')
        for i,e in enumerate(reads):
            if e['a']<hi and lo<e['b']:
                upper = reads[i+1]['seq'] if i+1<len(reads) else float('inf')
                debit = one([d for d in debits if e['seq']<d['seq']<upper and d['a']==e['b']-e['a']], 'credit debit')
                began = one([d for d in io_rows(sender,frame,'mux_read_begin') if d['a']==e['a'] and d['seq']<e['seq']], 'mux read attempt')
                send = one([d for d in io_rows(sender,frame,'channel_send_begin') if d['a']==e['a'] and d['b']==e['b']], 'channel send attempt')
                ended = one([d for d in io_rows(sender,frame,'channel_send_end') if d['a']==e['a'] and d['b']==e['b']], 'channel send completion')
                assert began['seq']<e['seq']<debit['seq']<send['seq']<ended['seq'], 'Producer source order'
                assert ended['c']==1, 'Unaccepted required record'
                assert all(send['seq']<d['seq'] for d in io_rows(sender,frame,'mux_batch_member')
                           if d['d']==1 and d['b']<e['b'] and e['a']<d['c'])
        members = [e for e in io_rows(sender,frame,'mux_batch_member') if e['d']==1 and e['b']<hi and lo<e['c']]
        covered(members,lo,hi,'b','c')
        stages['mux_batch_member'] = [e['seq'] for e in members]
        for name in ('mux_decode','mux_deliver_begin','mux_deliver_end','duplex_rx'):
            first,last = ('b','c') if name=='mux_decode' else ('a','b')
            rows = [e for e in io_rows(receiver,received,name)
                    if (name!='mux_decode' or e['d']==1) and e[first]<hi and lo<e[last]]
            covered(rows,lo,hi,first,last)
            if name=='mux_deliver_end': assert all(e['c']==1 for e in rows), 'Failed required Duplex delivery'
            stages[name] = [e['seq'] for e in rows]
        for decoded in io_rows(receiver,received,'mux_decode'):
            if decoded['d']==1 and decoded['b']<hi and lo<decoded['c']:
                began = one([e for e in io_rows(receiver,received,'mux_deliver_begin')
                             if e['a']==decoded['b'] and e['b']==decoded['c']], 'decoded record delivery begin')
                ended = one([e for e in io_rows(receiver,received,'mux_deliver_end')
                             if e['a']==decoded['b'] and e['b']==decoded['c']], 'decoded record delivery end')
                assert decoded['seq']<began['seq']<ended['seq'], 'Receiver source order'
        for name in ('fair_stage','mux_select','mux_defer'):
            stages[name] = [e['seq'] for e in io_rows(sender,frame,name) if e['d']==1 and e['b']<hi and lo<e['c']]
        batches = []
        for batch in sorted({e['a'] for e in members}):
            idx = by_conn[sender]
            selected = [e for e in idx[frame['conn'],'mux_select'] if e['a']==batch]
            one(selected,'physical first-frame selection')
            steps = {}
            for name in ('tls_write_begin','tls_write_end','tls_flush_begin','tls_flush_end'):
                e = one([e for e in idx[frame['conn'],name] if e['a']==batch],name)
                assert e['e']==(0 if name.endswith('begin') else 1), 'Required TLS operation incomplete/failed'
                steps[name] = e
            order = [steps[n]['seq'] for n in ('tls_write_begin','tls_write_end','tls_flush_begin','tls_flush_end')]
            assert order == sorted(order) and len(set(order))==4
            all_members = [e for e in idx[frame['conn'],'mux_batch_member'] if e['a']==batch]
            assert all_members and all(selected[0]['seq']<e['seq']<steps['tls_write_begin']['seq']
                                       for e in all_members), 'Physical batch order'
            primary_bytes = {0:12,1:20,2:12,3:12,4:16,5:16,6:16,7:16,8:8}
            minimum = sum(primary_bytes[e['d']]+(e['c']-e['b'] if e['d']==1 else e['e'] if e['d']==7 else 0)
                          for e in all_members)
            assert len({e['b'] for e in steps.values()})==1 and steps['tls_write_begin']['b']>=minimum>0, 'TLS clear-byte length'
            assert steps['tls_write_begin']['c'] <= steps['tls_write_end']['c'] <= steps['tls_flush_end']['c']
            batches.append(dict(batch=batch,first_selection_seq=selected[0]['seq'],
                                phase_seq={k:e['seq'] for k,e in steps.items()},
                                phase_ms={k:stamp(sender,e) for k,e in steps.items()},
                                ciphertext_interval_bound=[steps['tls_write_begin']['c'],steps['tls_flush_end']['c']],
                                limit='Batch bound includes possible concurrent TLS read-side output; exact encrypted frame mapping unknown'))
        return dict(sender=sender,receiver=receiver,tx_seq=frame['seq'],rx_seq=received['seq'],
                    stream_bytes=[lo,hi],variant=frame['c'],stage_seq=stages,batches=batches)

    coverage_by_index = {r['connection']:r for r in coverage['lifecycles']}
    echo_by_index = {r['index']:r for r in result['echo_trace']['connections']}
    assert set(coverage_by_index)==set(echo_by_index)==set(range(83))
    target_used = set(); path_rows = []; local_paths = {}
    for path,c in hello['client'].items():
        s = hello['server'][path]
        bind = phase('client',path,'path_bind')
        assert (bind['conn'],bind['stream'])==(c['conn'],c['stream']) and bind['a']>0
        peer_links = [e for e in roles['client']['events'] if e['event']=='local_peer' and e['a']==bind['a']]
        peer_link = one(peer_links,'local Peer -> path')
        socks = ledgers['client'][peer_link['conn']]
        assert socks['kind']=='socks'
        connection = one(by_conn['client'][socks['conn'],'connection'],'accept incarnation')
        local_paths[socks['conn']] = dict(path=path,peer=bind['a'],accepted_ms=stamp('client',connection),tuple=socks)
        required = {'client':('client_hello_begin','client_hello_end','client_ready_read','carrier_begin','carrier_end'),
                    'server':('server_hello','server_prepare_begin','server_prepare_end','target_connect_begin',
                              'target_connect_end','target_path','server_ready_begin','server_ready_end','carrier_begin','carrier_end')}
        phases = {}
        for role,names in required.items():
            phases[role] = {name:phase(role,path,name) for name in names}
        for role,frame in (('client',c),('server',s)):
            for name,e in phases[role].items():
                if name not in ('target_connect_begin','target_connect_end','target_path'):
                    assert (e['conn'],e['stream'])==(frame['conn'],frame['stream']), 'Phase identity differs from HELLO stream'
        for name in ('open_send_begin','open_send_end'):
            e = one(index['client'][c['conn'],c['stream'],name],name)
            phases['client'][name] = e
        assert phases['client']['open_send_begin']['seq']<phases['client']['open_send_end']['seq']
        assert phases['client']['open_send_end']['c']==1
        for name in ('attach_open','snapshot_begin','snapshot_end'):
            e = one([e for e in index['client'][c['conn'],c['stream'],name] if e['a']==bind['a']],name)
            phases['client'][name] = e
        for name in ('attach_begin','attach_end'):
            e = one([e for e in roles['client']['events'] if e['event']==name and e['a']==bind['a']],name)
            phases['client'][name] = e
        assert phases['client']['open_send_end']['seq']<phases['client']['attach_open']['seq'], 'Open/attach source order'
        for role in ('client','server'):
            assert phases[role]['carrier_begin']['seq']<phases[role]['carrier_end']['seq'], 'Carrier source order'
        ordered_client = [phases['client'][n]['seq'] for n in ('attach_begin','attach_open','snapshot_begin','snapshot_end','client_hello_begin','client_hello_end','client_ready_read','attach_end')]
        assert ordered_client==sorted(ordered_client) and len(set(ordered_client))==len(ordered_client)
        ordered_server = [phases['server'][n]['seq'] for n in ('server_hello','server_prepare_begin','target_connect_begin','target_connect_end','target_path','server_prepare_end','server_ready_begin','server_ready_end')]
        assert ordered_server==sorted(ordered_server) and len(set(ordered_server))==len(ordered_server)
        assert phases['server']['server_ready_end']['a']==1
        assert phases['client']['client_hello_begin']['seq'] < phases['client']['client_hello_end']['seq']
        assert phases['server']['server_prepare_begin']['seq'] < phases['server']['server_prepare_end']['seq']
        if phases['server']['server_hello']['b']:
            first = phase('server',path,'initial_deliver_begin'); last = phase('server',path,'initial_deliver_end')
            assert phases['server']['target_path']['seq']<first['seq']<last['seq']<phases['server']['server_prepare_end']['seq'], 'Initial delivery source order'
            assert first['a']==last['a']==phases['server']['server_hello']['b']
            phases['server'].update(initial_deliver_begin=first,initial_deliver_end=last)
        target_event = phases['server']['target_path']
        target = ledgers['server'][target_event['conn']]
        assert target['kind']=='target' and target['local_ip']==target['peer_ip']=='127.0.0.1'
        matches = []
        target_ms = stamp('server',target_event)
        allowance = 1+clocks['server']['conservative_uncertainty_ns']/1e6
        for i,e in echo_by_index.items():
            life = coverage_by_index[i]
            if target['local_port']==e['upstream_source_port'] and target['peer_port']==e['target_listen_port'] and \
               life['syn_ms']-allowance <= target_ms <= life['close_complete_ms']+allowance:
                matches.append(i)
        target_index = one(matches,'path -> target SYN/Echo incarnation')
        assert target_index not in target_used
        target_used.add(target_index)
        ready_tx = one(
            [e for e in paths['server'][path,'core_frame_tx'] if e['c']==1],'READY production')
        ready_rx = one([e for e in paths['client'][path,'core_frame_rx'] if e['c']==1],'READY read')
        path_rows.append(dict(path=path,peer=bind['a'],socks_conn=socks['conn'],target_conn=target['conn'],target_index=target_index,
                              target_syn_line=coverage_by_index[target_index]['syn_line'],
                              phase_seq={role:{name:e['seq'] for name,e in items.items()} for role,items in phases.items()},
                              phase_ms={role:{name:stamp(role,e) for name,e in items.items()} for role,items in phases.items()},
                              hello=boundary('client',c,'server',s),ready=boundary('server',ready_tx,'client',ready_rx)))
    assert target_used==set(range(83)) and len(local_paths)==83
    rows_by_path = {row['path']:row for row in path_rows}
    used_socks = set(); request_rows = []; small_paths = set()
    allowance = 1+clocks['client']['conservative_uncertainty_ns']/1e6
    for request in result['request_trace']:
        start,end = request['start_ms'],request['start_ms']+request['complete_ms']
        matches = [conn for conn,item in local_paths.items()
                   if item['tuple']['peer_ip']=='127.0.0.1' and item['tuple']['peer_port']==request['proxy_source_port'] and
                   start-allowance <= item['accepted_ms'] <= end+allowance]
        conn = one(matches,'request -> actual SOCKS four-tuple/incarnation')
        assert conn not in used_socks
        used_socks.add(conn); item=local_paths[conn]; small_paths.add(item['path'])
        target_index = rows_by_path[item['path']]['target_index']
        target = echo_by_index[target_index]
        assert target['phase']=='workload' and target['recv_bytes']==256 and target['sent_bytes']==289, 'Small request target mismatch'
        request_rows.append(dict(worker=request['worker'],index=request['index'],path=item['path'],peer=item['peer'],
                                 socks_conn=conn,accepted_ms=item['accepted_ms'],four_tuple=item['tuple'],
                                 target_index=target_index,start_ms=start,complete_at_ms=end,echo_total_ms=request['echo_total_ms']))
    assert len(request_rows)==len(small_paths)==80
    bulk_rows = []; bulk_paths = set()
    bulk_trace = result['bulk_trace']
    assert len(bulk_trace)==2 and {b['worker'] for b in bulk_trace}=={0,1}
    for bulk in bulk_trace:
        assert bulk['status']=='passed' and bulk['bytes']==4194304
        matches = [conn for conn,item in local_paths.items()
                   if item['tuple']['peer_ip']=='127.0.0.1' and item['tuple']['peer_port']==bulk['proxy_source_port'] and
                   bulk['connect_start_ms']-allowance <= item['accepted_ms'] <= bulk['complete_ms']+allowance]
        conn = one(matches,'bulk -> actual SOCKS four-tuple/incarnation')
        assert conn not in used_socks, 'Reused request/bulk SOCKS incarnation'
        used_socks.add(conn); item=local_paths[conn]; bulk_paths.add(item['path'])
        target_index = rows_by_path[item['path']]['target_index']
        target = echo_by_index[target_index]
        assert target['phase']=='workload' and target['recv_bytes']==4194304 and target['sent_bytes']==4194337, 'Bulk target mismatch'
        bulk_rows.append(dict(worker=bulk['worker'],path=item['path'],peer=item['peer'],socks_conn=conn,
                              target_index=target_index,accepted_ms=item['accepted_ms'],four_tuple=item['tuple']))
    assert len(bulk_paths)==2 and not bulk_paths.intersection(small_paths)
    warm_paths = set(hello['client'])-small_paths-bulk_paths
    warm, = warm_paths
    target = echo_by_index[rows_by_path[warm]['target_index']]
    assert target['phase']=='warm-up' and target['recv_bytes']==4 and target['sent_bytes']==37, 'Warm-up target mismatch'
    # All 83 paths retain complete DATA/FIN coverage; HELLO may carry a prefix.
    # Union coverage allows protocol replay, without counting it as new target data.
    data_rows = []
    targets_by_path = {row['path']:echo_by_index[row['target_index']] for row in path_rows}
    for path in sorted(hello['client']):
        target = targets_by_path[path]
        initial = phase('server',path,'server_hello')['b']
        snapshot = one([e for e in index['client'][hello['client'][path]['conn'],hello['client'][path]['stream'],'snapshot_end']
                        if e['a']==phase('client',path,'path_bind')['a']], 'initial snapshot')
        assert snapshot['b']==initial <= target['recv_bytes']
        for sender,receiver in (('client','server'),('server','client')):
            frames = [e for e in paths[sender][path,'core_frame_tx'] if e['c']==3]
            assert frames, 'Missing complete DATA/FIN observations'
            expected = target['recv_bytes'] if sender=='client' else target['sent_bytes']
            app = [dict(a=0,b=initial)] if sender=='client' and initial else []
            fins = []
            for frame in frames:
                size = frame['b']-frame['a']-25
                assert size>=0 and frame['d']+size<=expected
                app.append(dict(a=frame['d'],b=frame['d']+size))
                if frame['e']:
                    assert frame['e']==1 and frame['d']+size==expected
                    fins.append(frame['seq'])
                received = one([e for e in paths[receiver][path,'core_frame_rx'] if e['c']==3 and e['a']==frame['a'] and e['b']==frame['b']],
                               'DATA peer read')
                data_rows.append(dict(path=path,**boundary(sender,frame,receiver,received)))
            covered(app,0,expected)
            assert fins, 'Missing complete application FIN'
    return dict(paths=path_rows,requests=request_rows,bulk=bulk_rows,data=data_rows,
                limits=['Stage RAII end means function/scope exit; explicit READY/TLS result fields prove success',
                        'Channel send-end is a continuation observation and may follow receiver selection',
                        'Fair-stage is optional when the original writer receives its first frame directly'])
