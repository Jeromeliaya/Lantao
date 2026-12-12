#!/usr/bin/env python3
"""Fail-closed metadata, clock and SYN-incarnation tests; no workload resampling."""
import copy
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True
assert __debug__
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('tested_protocol_checker',HERE/'check-mux-protocol-trace.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def event(name,seq,**fields):
    e = dict(event=name,seq=seq,t_ns=10*seq,conn=1,stream=0,path=0,a=0,b=0,c=0,d=0,e=0)
    e.update(fields)
    return e


trace = dict(schema='mux-protocol-v1',role='client',pid=1,complete=True,event_capacity=131072,
             connection_capacity=4096,overflow_events=0,overflow_connections=0,parser_errors=0,
             start_calibration=dict(mono_before_ns=0,unix_ns=1000000000,mono_after_ns=2),
             end_calibration=dict(mono_before_ns=100,unix_ns=1000000100,mono_after_ns=102),
             connections=[dict(conn=1,kind='transport',local_ip='127.0.0.1',local_port=12000,
                               peer_ip='127.0.0.2',peer_port=443)],
             events=[event('process_begin',1,conn=0),event('connection',2),
                     event('raw_tx',3,a=0,b=10,c=10),event('raw_tx',4,a=10,b=13,c=3),
                     event('core_frame_tx',5,stream=1,path=42,a=0,b=154,c=0),
                     event('core_frame_tx',6,stream=1,path=42,a=154,b=171,c=4,d=256),
                     event('process_return',7,conn=0)])
assert m.validate_trace(trace)['events']==7
checks = []


def rejects(name,mutate,base=trace,validate=m.validate_trace):
    value = copy.deepcopy(base)
    mutate(value)
    try:
        validate(value)
    except (AssertionError,KeyError):
        checks.append(name)
    else:
        raise AssertionError('Invalid metadata accepted: '+name)


def row(t,name):
    return next(e for e in t['events'] if e['event']==name)


def resequence(t):
    for seq,e in enumerate(t['events'],1):
        e.update(seq=seq,t_ns=seq*10)
    end = len(t['events'])*10+10
    t['end_calibration'].update(mono_before_ns=end,unix_ns=1000000000+end,mono_after_ns=end+2)
    return t


def lifecycle(t,operation):
    operation(t['events'])
    resequence(t)


def extra_event(t,name,**fields):
    t['events'].insert(-1,event(name,0,**fields))
    return resequence(t)


rejects('collector_overflow',lambda t:t.update(overflow_events=1))
rejects('parser_error_counter',lambda t:t.update(parser_errors=1))
rejects('parser_error_observation_with_zero_counter',lambda t:extra_event(t,'parser_error'))
rejects('missing_normal_dump',lambda t:t.update(complete=False))
rejects('extra_top_level_field',lambda t:t.update(payload='must-never-be-output'))
rejects('missing_top_level_field',lambda t:t.pop('schema'))
rejects('unknown_event',lambda t:row(t,'connection').update(event='made_up_observation'))
rejects('duplicate_sequence',lambda t:t['events'][1].update(seq=1))
rejects('regressing_monotonic_time',lambda t:t['events'][1].update(t_ns=1))
rejects('unregistered_connection',lambda t:row(t,'raw_tx').update(conn=2))
rejects('duplicate_incarnation',lambda t:t['connections'].append(copy.deepcopy(t['connections'][0])))
rejects('cipher_byte_gap',lambda t:t['events'][3].update(a=11,b=14))
rejects('cipher_byte_length_mismatch',lambda t:t['events'][3].update(c=4))
rejects('logical_frame_gap',lambda t:t['events'][5].update(a=155))
rejects('unbound_hello_path',lambda t:row(t,'core_frame_tx').update(path=0))
rejects('event_payload_field',lambda t:t['events'][0].update(payload='must-never-be-output'))
rejects('reversed_clock_bracket',lambda t:t['start_calibration'].update(mono_after_ns=0,mono_before_ns=2))
rejects('time_outside_calibration',lambda t:t['end_calibration'].update(mono_before_ns=50,mono_after_ns=52))
rejects('missing_process_begin',lambda t:lifecycle(t,lambda rows:rows.pop(0)))
rejects('missing_process_return',lambda t:lifecycle(t,lambda rows:rows.pop()))
rejects('duplicate_process_begin',lambda t:extra_event(t,'process_begin',conn=0))
rejects('duplicate_process_return',lambda t:extra_event(t,'process_return',conn=0))
rejects('late_process_begin',lambda t:lifecycle(t,lambda rows:rows.insert(1,rows.pop(0))))
rejects('early_process_return',lambda t:lifecycle(t,lambda rows:rows.insert(-1,rows.pop())))
rejects('lifecycle_identity_metadata',lambda t:row(t,'process_begin').update(conn=1))
for key in ('pid','event_capacity','connection_capacity','overflow_events','overflow_connections','parser_errors'):
    rejects('float_trace_'+key,lambda t,k=key:t.update({k:float(t[k])}))
    rejects('bool_trace_'+key,lambda t,k=key:t.update({k:False if t[k]==0 else True}))
rejects('pid_overflow',lambda t:t.update(pid=2**32))
rejects('complete_integer',lambda t:t.update(complete=1))
rejects('connections_not_array',lambda t:t.update(connections={}))
rejects('events_not_array',lambda t:t.update(events=tuple(t['events'])))
for key in m.NUMERIC:
    rejects('bool_event_'+key,lambda t,k=key:row(t,'connection').update({k:True}))
    rejects('float_event_'+key,lambda t,k=key:row(t,'connection').update({k:float(row(t,'connection')[k])}))
rejects('stream_overflow',lambda t:row(t,'connection').update(stream=2**32))
rejects('event_u64_overflow',lambda t:row(t,'connection').update(a=2**64))
for key in ('conn','local_port','peer_port'):
    rejects('bool_connection_'+key,lambda t,k=key:t['connections'][0].update({k:True}))
rejects('numeric_ip',lambda t:t['connections'][0].update(local_ip=2130706433))
rejects('bool_calibration',lambda t:t['start_calibration'].update(mono_before_ns=False))
rejects('calibration_u64_overflow',lambda t:t['end_calibration'].update(unix_ns=2**64))
marked = copy.deepcopy(trace); marked['unit_fixture'] = True
rejects('production_rejects_unit_marker',lambda t:None,marked)
assert m.validate_trace(marked,unit_fixture=True)['events']==7
assert m.validate_trace(trace,unit_fixture=True)['events']==7
rejects('nontrue_unit_marker',lambda t:t.update(unit_fixture=1),marked,
        lambda t:m.validate_trace(t,unit_fixture=True))
rejects('opt_in_still_rejects_unknown_fields',lambda t:t.update(untrusted=True),marked,
        lambda t:m.validate_trace(t,unit_fixture=True))
# Shutdown error/cancellation observations remain legal after the required records.
for name in ('raw_tx_error','raw_rx_error','duplex_tx_error','duplex_rx_error','wait_cancelled',
             'raw_tx_pending','raw_tx_resume','raw_rx_pending','raw_rx_resume','raw_rx_eof',
             'duplex_tx_pending','duplex_tx_resume','duplex_rx_pending','duplex_rx_resume','duplex_rx_eof',
             'mux_defer','fair_stage','credit_wait_begin','credit_wait_end'):
    assert m.validate_trace(extra_event(copy.deepcopy(trace),name))
# A reported TLS operation failure is schema-valid; required successful links are checked separately.
assert m.validate_trace(extra_event(copy.deepcopy(trace),'tls_write_end',c=13,e=2))
rejects('stale_tls_snapshot',lambda t:extra_event(t,'tls_write_end',c=12,e=1))
rejects('missing_tls_outcome',lambda t:extra_event(t,'tls_write_end',c=13,e=0))


def frame(t,kind,size,fin=0,detail=0):
    return extra_event(t,'core_frame_rx',stream=2,path=43,b=size,c=kind,d=detail,e=fin)


for kind,sizes in ((0,(154,71684)),(1,(17,)),(2,(16,71684)),(3,(25,71684)),
                   (4,(17,)),(5,(16,)),(6,(16,)),(7,(16,)),(9,(8,)),(11,(16,71684))):
    for size in sizes:
        assert m.validate_trace(frame(copy.deepcopy(trace),kind,size))
    if kind in (1,3,4):
        assert m.validate_trace(frame(copy.deepcopy(trace),kind,sizes[0],fin=1))
        rejects('invalid_fin_'+str(kind),lambda t,k=kind,s=sizes[0]:frame(t,k,s,fin=2))
    else:
        rejects('unexpected_fin_'+str(kind),lambda t,k=kind,s=sizes[0]:frame(t,k,s,fin=1))
for kind,size in ((0,94),(0,153),(0,71685),(1,16),(1,18),(2,15),(2,71685),
                  (3,24),(3,71685),(4,20),(4,16),(5,15),(5,17),(6,15),(6,17),
                  (7,15),(7,17),(9,7),(9,9),(11,15),(11,71685),(8,25),(10,154),(12,17)):
    rejects(f'invalid_frame_{kind}_{size}',lambda t,k=kind,s=size:frame(t,k,s))
for kind in (0,2,9,11):
    rejects('unexpected_frame_detail_'+str(kind),lambda t,k=kind:frame(t,k,154 if k==0 else 8 if k==9 else 16,detail=1))

def report_fixture():
    connections = []
    for index,size in enumerate([4]+[256]*80+[4194304]*2):
        # Warm-up can precede the workload origin; finite clocks need no invented deadline.
        start = 99.0 if index==0 else 101.0+index
        operations = [(op,min(65536,size-offset),'echo')
                      for offset in range(0,size,65536) for op in ('recv','send')]
        operations.extend((('recv',0,'echo'),('send',33,'trailer')))
        events = [dict(operation=op,bytes=n,requested_bytes=65536 if op=='recv' else n,
                       phase=phase,status='passed',start_seconds=start+i*.1,done_seconds=start+i*.1+.05)
                  for i,(op,n,phase) in enumerate(operations)]
        connections.append(dict(index=index,phase='warm-up' if index==0 else 'workload',
            status='passed',stage='complete',events=events,recv_bytes=size,sent_bytes=size+33,trailer_bytes=33,
            tcp_nodelay_before=0,tcp_nodelay_after=1,target_listen_port=40000,upstream_source_port=50000+index,
            start_seconds=start,eof_seconds=events[-2]['done_seconds'],trailer_start_seconds=events[-1]['start_seconds'],
            trailer_done_seconds=events[-1]['done_seconds'],complete_seconds=events[-1]['done_seconds']+.05))
    parent = m.PARENTS['baseline']
    label = (f'mux-protocol-v1; order=normal; parent={parent}; instrumented-derived=true; '
             'target-NODELAY=1; transport-only-shaping; requested-seed=20261211')
    return dict(schema=2,status='passed',active_case=None,not_run=[],
        case_counts=dict(planned=1,passed=1,failed=0,not_run=0),
        parameters=dict(runs=1,bulk_flows=2,bulk_bytes=4194304,small_flows=4,requests=20,request_bytes=256,
            carrier='tcp',resumable=True,close_mode='graceful',trace_requests=True,trace_bulk=True,trace_echo=True,
            echo_nodelay=True,transport_ip='127.0.0.2',runner=[],disable_mux=False,trace_runtime_quiet=True,
            network_label=label),
        environment=dict(workload_commit=parent,diagnostic_harness_commit='c'*40,workflow_run_id='123',
                         workflow_run_attempt='1',network=label,runner=[]),
        results=[dict(status='passed',carrier='tcp',run=1,worker_errors=[],
            workload_start_unix_ns=1000000000,workload_start_monotonic_seconds=100.0,
            counts=dict(small_attempted=80,small_echoed=80,small_completed=80,bulk_attempted=2,
                        bulk_completed=2,bulk_bytes_echoed=8388608),
            bulk=[dict(worker=w,bytes=4194304,seconds=1.0,close_ms=1.0,start_ms=1.0,complete_ms=1002.0)
                  for w in range(2)],
            request_trace=[dict(worker=w,index=i,status='passed',stage='complete',proxy_source_port=30000+w*20+i,
                                start_ms=1.0,connect_ms=1.0,send_ms=1.0,echo_ms=1.0,echo_total_ms=3.0,
                                close_ms=1.0,complete_ms=4.0) for w in range(4) for i in range(20)],
            bulk_trace=[dict(worker=w,bytes=4194304,status='passed',stage='complete',proxy_source_port=31000+w,
                             connect_start_ms=0.0,connect_done_ms=1.0,transfer_start_ms=2.0,transfer_end_ms=1002.0,
                             close_start_ms=1003.0,close_end_ms=1004.0,complete_ms=1005.0,seconds=1.0,close_ms=1.0,
                             blocks=[dict(index=i,bytes=65536,start_ms=2.0+i*10,send_done_ms=3.0+i*10,echo_done_ms=4.0+i*10,
                                          status='passed',stage='complete') for i in range(64)])
                        for w in range(2)],
            echo_trace=dict(status='captured',active_connections=0,truncated=False,dropped_records=0,
                            tcp_nodelay_requested=True,connections_seen=83,record_limit=20000,
                            records=83+sum(len(c['events']) for c in connections),connections=connections))])


report = report_fixture()
m.validate_protocol_report(report)
for parent in m.PARENTS.values():
    for order in ('normal','reverse'):
        valid = copy.deepcopy(report)
        label = report['parameters']['network_label'].replace(m.PARENTS['baseline'],parent).replace('order=normal','order='+order)
        valid['environment'].update(workload_commit=parent,network=label)
        valid['parameters']['network_label'] = label
        m.validate_protocol_report(valid)


def rejects_report(name,mutate):
    rejects(name,mutate,report,m.validate_protocol_report)


rejects_report('report_schema_float',lambda r:r.update(schema=2.0))
for key in ('runs','bulk_flows','bulk_bytes','small_flows','requests','request_bytes'):
    rejects_report('float_param_'+key,lambda r,k=key:r['parameters'].update({k:float(r['parameters'][k])}))
rejects_report('bool_runs',lambda r:r['parameters'].update(runs=True))
for key in ('resumable','trace_requests','trace_bulk','trace_echo','echo_nodelay','disable_mux','trace_runtime_quiet'):
    rejects_report('integer_boolean_param_'+key,lambda r,k=key:r['parameters'].update({k:int(r['parameters'][k])}))
for key in report['case_counts']:
    rejects_report('float_case_count_'+key,lambda r,k=key:r['case_counts'].update({k:float(r['case_counts'][k])}))
rejects_report('bool_case_count',lambda r:r['case_counts'].update(failed=False))
rejects_report('float_workload_count',lambda r:r['results'][0]['counts'].update(small_completed=80.0))
rejects_report('bool_echo_count',lambda r:r['results'][0]['echo_trace'].update(active_connections=False))
rejects_report('integer_truncated',lambda r:r['results'][0]['echo_trace'].update(truncated=0))
rejects_report('bool_echo_index',lambda r:r['results'][0]['echo_trace']['connections'][1].update(index=True))
rejects_report('bool_request_worker',lambda r:r['results'][0]['request_trace'][20].update(worker=True))
rejects_report('bool_bulk_worker',lambda r:r['results'][0]['bulk_trace'][1].update(worker=True))
rejects_report('float_bulk_bytes',lambda r:r['results'][0]['bulk'][0].update(bytes=4194304.0))
rejects_report('bool_echo_event_bytes',lambda r:r['results'][0]['echo_trace']['connections'][0]['events'][-2].update(bytes=False))
rejects_report('bulk_trace_missing',lambda r:r['results'][0].pop('bulk_trace'))
rejects_report('bulk_trace_short',lambda r:r['results'][0]['bulk_trace'].pop())
rejects_report('bulk_trace_duplicate_worker',lambda r:r['results'][0]['bulk_trace'][1].update(worker=0))
rejects_report('bulk_trace_failed',lambda r:r['results'][0]['bulk_trace'][0].update(status='failed'))
rejects_report('network_environment_mismatch',lambda r:r['environment'].update(network='loopback-unshaped'))
rejects_report('network_label_wrong_parent',lambda r:r['parameters'].update(network_label=r['parameters']['network_label'].replace(m.PARENTS['baseline'],m.PARENTS['candidate'])))
rejects_report('network_label_extra_text',lambda r:r['parameters'].update(network_label=r['parameters']['network_label']+'; qdisc-proved=true'))
for value in (float('nan'),float('inf'),-float('inf'),True):
    rejects_report('bad_monotonic_'+str(value),lambda r,v=value:r['results'][0].update(workload_start_monotonic_seconds=v))
    rejects_report('bad_request_timestamp_'+str(value),lambda r,v=value:r['results'][0]['request_trace'][0].update(complete_ms=v))
    rejects_report('bad_bulk_timestamp_'+str(value),lambda r,v=value:r['results'][0]['bulk_trace'][0].update(complete_ms=v))
    rejects_report('bad_bulk_block_timestamp_'+str(value),lambda r,v=value:r['results'][0]['bulk_trace'][0]['blocks'][0].update(echo_done_ms=v))
    rejects_report('bad_echo_timestamp_'+str(value),lambda r,v=value:r['results'][0]['echo_trace']['connections'][0]['events'][0].update(start_seconds=v))
# check_case must run this wrapper before attempting identities, packets or trace links.
invalid = copy.deepcopy(report); invalid['case_counts']['planned'] = True
try:
    m.check_case(invalid,[],{},'baseline','',{})
except AssertionError as error:
    assert str(error) == 'Noninteger case count'
    checks.append('check_case_uses_strict_report')
else:
    raise AssertionError('check_case skipped strict report validation')

forward = ('127.0.0.1',12000,'127.0.0.2',443)
text = '\n'.join([
    '1.000000 IP 127.0.0.1.12000 > 127.0.0.2.443: Flags [S], seq 100, win 1000, length 0',
    '1.001000 IP 127.0.0.2.443 > 127.0.0.1.12000: Flags [S.], seq 200, ack 101, win 1000, length 0',
    '1.002000 IP 127.0.0.1.12000 > 127.0.0.2.443: Flags [.], ack 201, win 1000, length 0',
    '1.003000 IP 127.0.0.1.12000 > 127.0.0.2.443: Flags [P.], seq 106:111, ack 201, win 1000, length 5',
    '1.004000 IP 127.0.0.2.443 > 127.0.0.1.12000: Flags [.], ack 101, win 1000, options [sack 1 {106:111}], length 0',
    '1.005000 IP 127.0.0.1.12000 > 127.0.0.2.443: Flags [P.], seq 101:106, ack 201, win 1000, length 5',
    '1.006000 IP 127.0.0.2.443 > 127.0.0.1.12000: Flags [.], ack 111, win 1000, length 0'])
packets = m.local.parse(text,1)
epoch, = m.epochs(packets,forward)
direction = m.tcp_observations(epoch,forward)[0]
assert direction['captured_payload_intervals']==[[0,10]]
gap, = direction['gap_observations']
assert gap['hole_cipher_offsets']==[0,5] and gap['first_later_overlap_line']==6 and gap['first_advanced_ack_line']==7
# Replaying a completed SYN cannot be absorbed as an initial retransmission.
late_syn = copy.deepcopy(packets[0]); late_syn.update(ms=7,line=8)
try:
    m.epochs(packets+[late_syn],forward)
except AssertionError:
    checks.append('same_ISN_SYN_after_establishment')
else:
    raise AssertionError('Established SYN replay accepted')
# A retransmitted initial SYN before SYNACK remains supported.
early = copy.deepcopy(packets[0]); early.update(ms=.5,line=1)
assert len(m.epochs([packets[0],early]+packets[1:],forward))==1
print(f'PASS: {len(checks)} invalid metadata/lifecycle cases rejected; valid metadata, raw intervals, directional SACK and initial SYN retransmission accepted')
