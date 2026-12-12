#!/usr/bin/env python3
"""Validate bounded metadata and bind both sides to decoded TCP incarnations.

This is evidence integrity, not a claim that TLS flush means on-wire delivery or
that an encrypted packet contains one particular protocol frame.
"""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import ipaddress
import json
import math
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
assert __debug__, 'Do not disable evidence assertions'
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('protocol_local_tcp', HERE / 'check-protocol-local-tcp.py')
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)
link_spec = importlib.util.spec_from_file_location('protocol_trace_links', HERE / 'protocol-trace-links.py')
links = importlib.util.module_from_spec(link_spec)
link_spec.loader.exec_module(links)
PARENTS = {'baseline':'dcb360757c3d32cc835a443dbf567620430c1d1e',
           'candidate':'a83c0173ba307f6fa1a098be1c3ec268635b3564'}
LOCK_SHA256 = {'baseline':'fb58f7501e338bac061060daa2bad63245f70df2eae4661d55778a62da3993e0',
               'candidate':'85ac923135c307a1804a95f995e768f60a2faba320f2ec5719861e9c871f2f0d'}
NUMERIC = ('seq','t_ns','conn','stream','path','a','b','c','d','e')
TRACE_FIELDS = {'schema','role','pid','event_capacity','connection_capacity','overflow_events',
                'overflow_connections','parser_errors','complete','start_calibration',
                'end_calibration','connections','events'}
# Production names emitted by the unchanged observer and the two pinned patcher branches.
EVENTS = frozenset('''
    process_begin process_return connection parser_error
    raw_tx raw_rx raw_rx_eof raw_tx_pending raw_tx_resume raw_tx_error
    raw_rx_pending raw_rx_resume raw_rx_error
    core_frame_tx core_frame_rx duplex_tx duplex_rx duplex_rx_eof
    duplex_tx_pending duplex_tx_resume duplex_tx_error
    duplex_rx_pending duplex_rx_resume duplex_rx_error
    tls_write_begin tls_write_end tls_flush_begin tls_flush_end wait_cancelled
    carrier_begin carrier_end local_peer attach_begin attach_end attach_open
    snapshot_begin snapshot_end path_bind client_hello_begin client_hello_end client_ready_read
    server_hello server_prepare_begin server_prepare_end server_ready_begin server_ready_end
    target_connect_begin target_connect_end target_path initial_deliver_begin initial_deliver_end
    open_send_begin open_send_end mux_deliver_begin mux_deliver_end credit_wait_begin credit_wait_end
    mux_read_begin mux_read credit_debit credit_update channel_send_begin channel_send_end
    mux_select mux_defer mux_decode mux_batch_begin mux_batch_end mux_batch_member fair_stage
'''.split())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_provenance(root, record):
    release = {'x86_64-unknown-linux-musl':'1.100.1', 'aarch64-unknown-linux-gnu':'1.87.0'}
    assert record['target'] in release, 'Unsupported diagnostic build target'
    compiler = record['rustc']
    assert type(compiler) is str and compiler.startswith(f"rustc {release[record['target']]} ")
    assert re.search(r'^release: '+re.escape(release[record['target']])+r'$',compiler,re.M)
    assert re.search(r'^host: \S+$',compiler,re.M), 'Missing rustc -Vv host metadata'
    names = {'mux-protocol-diagnostic.rs','instrument-mux-protocol.py','build-mux-protocol.py',
             'diagnostic-mux-protocol.sh','check-mux-protocol-trace.py','check-protocol-local-tcp.py',
             'protocol-capture-source33.py','protocol-capture-derivation.json','protocol-trace-links.py',
             'test-mux-protocol-instrumentation.py','test-mux-protocol-checker.py','test-mux-protocol-links.py',
             'benchmark-runtime.py','smoke-runtime.py'}
    assert set(record['tools_sha256'])==names
    for name, expected in record['tools_sha256'].items():
        assert re.fullmatch(r'[0-9a-f]{64}',expected)
        assert digest(root/'derivation'/'tools'/name)==expected
        assert digest(HERE/name)==expected, 'Tool does not match this exact diagnostic harness'
    assert digest(root/'derivation'/'mux-protocol-diagnostic.rs')==record['module_sha256']
    assert record['module_sha256']==record['tools_sha256']['mux-protocol-diagnostic.rs']
    ledger = json.loads((root/'derivation'/'tools'/'protocol-capture-derivation.json').read_text())
    for name,expected in ledger['new'].items():
        assert digest(root/'derivation'/'tools'/name)==expected
    assert set(record['sources'])==set(PARENTS)
    for label,source in record['sources'].items():
        assert source['parent']==PARENTS[label] and source['instrumented_derivative'] is True
        assert source['lock_sha256'] == LOCK_SHA256[label], 'Pinned source lock hash mismatch'
        assert digest(root/'derivation'/f'{label}-source.diff')==source['source_diff_sha256']
        manifest_path = root/'derivation'/f'{label}-source.json'
        assert digest(manifest_path)==source['patcher_manifest_sha256']
        manifest = json.loads(manifest_path.read_text())
        changed = json.loads((root/'derivation'/f'{label}-changed-files.json').read_text())
        assert manifest['schema']=='mux-protocol-patch-v1' and manifest['parent']==source['parent']
        assert manifest['module_sha256']==record['module_sha256']
        assert manifest['patcher_sha256']==record['tools_sha256']['instrument-mux-protocol.py']
        assert manifest['files']==changed==source['changed_files']
        assert changed['src/protocol_diagnostic.rs']['after_sha256']==record['module_sha256']
        assert set(source['binary_sha256'])=={'lantao-server','lantao-client'}
        for name,expected in source['binary_sha256'].items():
            assert digest(root/'derived'/label/name)==expected


def endpoint(c):
    return (c['local_ip'],c['local_port'],c['peer_ip'],c['peer_port'])


def reverse(t):
    return (t[2],t[3],t[0],t[1])


def packet_tuple(q):
    return (q['src'],q['sport'],q['dst'],q['dport'])


def calibration(trace):
    rows = [trace['start_calibration'],trace['end_calibration']]
    midpoints = []
    for row in rows:
        assert type(row) is dict and set(row) == {'mono_before_ns','unix_ns','mono_after_ns'}
        assert all(type(v) is int and 0 <= v < 2**64 for v in row.values())
        assert row['mono_before_ns'] <= row['mono_after_ns']
        midpoints.append((row['mono_before_ns'] + row['mono_after_ns']) / 2)
    assert midpoints[1] >= midpoints[0]
    offset = rows[0]['unix_ns'] - midpoints[0]
    drift = rows[1]['unix_ns'] - midpoints[1] - offset
    uncertainty = max((r['mono_after_ns']-r['mono_before_ns'])/2 for r in rows) + abs(drift)
    return dict(unix_minus_mono_ns=offset, observed_drift_ns=drift,
                conservative_uncertainty_ns=uncertainty,
                limit='Unix/monotonic bracket plus observed drift; scheduling/wire timestamp error is additional')


def validate_trace(trace, *, unit_fixture=False):
    assert type(unit_fixture) is bool and type(trace) is dict
    allowed = TRACE_FIELDS | ({'unit_fixture'} if unit_fixture else set())
    assert set(trace) in (TRACE_FIELDS, allowed), 'Unexpected or missing trace fields'
    if 'unit_fixture' in trace:
        assert unit_fixture and trace['unit_fixture'] is True, 'Unit fixture requires explicit opt-in'
    assert type(trace['schema']) is str and trace['schema'] == 'mux-protocol-v1'
    assert type(trace['role']) is str and trace['role'] in ('client','server')
    assert type(trace['pid']) is int and 0 < trace['pid'] < 2**32 and trace['complete'] is True
    for key,expected in (('event_capacity',131072),('connection_capacity',4096),
                         ('overflow_events',0),('overflow_connections',0),('parser_errors',0)):
        assert type(trace[key]) is int and trace[key] == expected, f'Invalid collector field: {key}'
    events, connections = trace['events'], trace['connections']
    assert type(events) is list and type(connections) is list
    assert 2 <= len(events) <= trace['event_capacity'] and len(connections) <= trace['connection_capacity']
    ids = set()
    for c in connections:
        assert type(c) is dict and set(c) == {'conn','kind','local_ip','local_port','peer_ip','peer_port'}
        assert type(c['conn']) is int and 0 < c['conn'] < 2**64 and c['conn'] not in ids
        ids.add(c['conn'])
        assert type(c['kind']) is str and c['kind'] in ('transport','socks','target')
        assert all(type(c[k]) is str for k in ('local_ip','peer_ip'))
        assert ipaddress.ip_address(c['local_ip']).is_loopback and ipaddress.ip_address(c['peer_ip']).is_loopback
        assert all(type(c[k]) is int and 1 <= c[k] <= 65535 for k in ('local_port','peer_port'))
    previous_seq = previous_time = 0
    raw = defaultdict(int)
    frames = defaultdict(int)
    for e in events:
        assert type(e) is dict and set(e) == {'event',*NUMERIC}, 'Unexpected metadata fields'
        assert type(e['event']) is str and e['event'] in EVENTS, 'Unknown observation event'
        assert e['event'] != 'parser_error', 'Parser error observation'
        assert all(type(e[k]) is int and 0 <= e[k] < 2**64 for k in NUMERIC)
        assert e['stream'] < 2**32, 'Stream identity exceeds observer u32'
        assert e['seq'] == previous_seq + 1 and e['t_ns'] >= previous_time
        previous_seq,previous_time = e['seq'],e['t_ns']
        assert e['conn'] == 0 or e['conn'] in ids, 'Unregistered incarnation ID'
        if e['event'] in ('process_begin','process_return'):
            assert all(e[k] == 0 for k in NUMERIC if k not in ('seq','t_ns')), 'Invalid lifecycle metadata'
        if e['event'] in ('raw_tx','raw_rx'):
            key = (e['event'],e['conn'])
            assert e['conn'] and e['a'] == raw[key] and e['b']-e['a'] == e['c']
            raw[key] = e['b']
        if e['event'] in ('tls_write_begin','tls_write_end','tls_flush_begin','tls_flush_end'):
            assert e['c']==raw['raw_tx',e['conn']] and e['d']==raw['raw_rx',e['conn']], 'TLS snapshot differs from serialized raw counters'
            assert e['e'] in ((0,) if e['event'].endswith('begin') else (1,2)), 'TLS outcome missing'
        if e['event'] in ('core_frame_tx','core_frame_rx'):
            key = (e['event'],e['conn'],e['stream'])
            assert e['conn'] and e['stream'] and e['a'] == frames[key] and e['b'] > e['a']
            kind, size = e['c'], e['b']-e['a']
            assert kind in (0,1,2,3,4,5,6,7,9,11) and size <= 71684, 'Invalid core frame variant or maximum size'
            if kind == 0:
                assert size >= 154 and e['path'] > 0, 'HELLO needs minimum envelope and non-secret path identity'
            elif kind in (1,4):
                assert size == 17, 'READY/ACK envelope must be 17 bytes'
            elif kind == 3:
                assert size >= 25, 'DATA envelope must be at least 25 bytes'
            elif kind in (5,6,7):
                assert size == 16, 'Activate/Ping/Pong envelope must be 16 bytes'
            elif kind == 9:
                assert size == 8, 'Close envelope must be 8 bytes'
            else:
                assert size >= 16, 'Error/Padding envelope must be at least 16 bytes'
            assert e['e'] in (0,1) if kind in (1,3,4) else e['e'] == 0, 'Invalid core frame FIN metadata'
            if kind in (0,2,9,11):
                assert e['d'] == 0, 'Unexpected core frame detail metadata'
            frames[key] = e['b']
    names = [e['event'] for e in events]
    assert names[0] == 'process_begin' and names.count('process_begin') == 1, 'Exactly one initial process_begin required'
    assert names[-1] == 'process_return' and names.count('process_return') == 1, 'Exactly one final process_return required'
    clock = calibration(trace)
    assert trace['start_calibration']['mono_before_ns'] <= events[0]['t_ns']
    assert events[-1]['t_ns'] <= trace['end_calibration']['mono_after_ns']
    return dict(role=trace['role'],pid=trace['pid'],events=len(events),connections=len(connections),
                calibration=clock,raw_totals=[dict(event=k[0],conn=k[1],bytes=v) for k,v in sorted(raw.items())])


def epochs(group, forward):
    """Use the complete four-tuple, SYN identity and handshake, not a source port."""
    result, seen = [], set()
    isn = remote_isn = None
    established = False
    previous = -math.inf
    for q in group:
        assert q['ms'] >= previous
        previous = q['ms']
        direction = packet_tuple(q) == forward
        assert direction or packet_tuple(q) == reverse(forward)
        if direction and q['flags'] == 'S':
            assert q['length'] == 0
            if not result or q['seq'] != isn:
                assert q['seq'] not in seen, 'SYN ISN reused across incarnations'
                assert not result or established
                seen.add(q['seq'])
                isn,remote_isn,established = q['seq'],None,False
                result.append(dict(packets=[],sender_isn=isn))
            else:
                assert not established, 'same-ISN SYN after establishment'
            result[-1]['packets'].append(q)
            continue
        assert result, 'Physical stream capture lacks initial SYN'
        if 'S' in q['flags']:
            assert not direction and q['flags'] == 'S.' and not established and q['length'] == 0
            assert q['ack'] == (isn+1)%local.MODULUS
            assert remote_isn is None or q['seq'] == remote_isn
            remote_isn = q['seq']
            result[-1]['receiver_isn'] = remote_isn
        else:
            assert remote_isn is not None
            if direction and '.' in q['flags'] and q['ack'] == (remote_isn+1)%local.MODULUS:
                established = True
            assert established, 'Capture has data/control before completed handshake'
        result[-1]['packets'].append(q)
    assert result and established
    return result


def merge(intervals):
    result = []
    for first,last in sorted(intervals):
        if result and first <= result[-1][1]:
            result[-1][1] = max(result[-1][1],last)
        else:
            result.append([first,last])
    return result


def tcp_observations(epoch, forward):
    result = []
    for direction,isn in ((forward,epoch['sender_isn']),(reverse(forward),epoch['receiver_isn'])):
        base = (isn+1)%local.MODULUS
        sent = [q for q in epoch['packets'] if packet_tuple(q)==direction and q['length']]
        intervals = merge([((q['seq']-base)%local.MODULUS,(q['seq']-base)%local.MODULUS+q['length']) for q in sent])
        observations = []
        for q in epoch['packets']:
            if packet_tuple(q) != reverse(direction) or q['ack'] is None:
                continue
            ack = (q['ack']-base)%local.MODULUS
            sacks = [((int(x)-base)%local.MODULUS,(int(y)-base)%local.MODULUS)
                     for x,y in re.findall(r'\{(\d+):(\d+)\}',q['raw'])]
            beyond = [x for x,y in sacks if ack < x < y < 2**31]
            if beyond:
                high = min(beyond)
                fills = [s for s in sent if s['line'] > q['line'] and
                         (s['seq']-base)%local.MODULUS < high and
                         (s['seq']-base)%local.MODULUS+s['length'] > ack]
                advanced = [s for s in epoch['packets'] if s['line'] > q['line'] and
                            packet_tuple(s)==reverse(direction) and s['ack'] is not None and
                            high <= (s['ack']-base)%local.MODULUS < 2**31]
                observations.append(dict(ack_line=q['line'],observed_ms=q['ms'],hole_cipher_offsets=[ack,high],
                                         sack_intervals=sacks,first_later_overlap_line=fills[0]['line'] if fills else None,
                                         first_later_overlap_ms=fills[0]['ms'] if fills else None,
                                         first_advanced_ack_line=advanced[0]['line'] if advanced else None,
                                         first_advanced_ack_ms=advanced[0]['ms'] if advanced else None))
        result.append(dict(tuple=list(direction),syn_isn=isn,cipher_sequence_base=base,
                           captured_payload_intervals=intervals,gap_observations=observations))
    return result


def validate_protocol_report(report):
    """Extend the pinned local contract; network labels describe metadata, not qdisc state."""
    local.validate_report(report)
    assert type(report['schema']) is int
    params, environment = report['parameters'], report['environment']
    for key in ('runs','bulk_flows','bulk_bytes','small_flows','requests','request_bytes'):
        assert type(params[key]) is int, f'Noninteger workload parameter: {key}'
    for key in ('resumable','trace_requests','trace_bulk','trace_echo','echo_nodelay',
                'disable_mux','trace_runtime_quiet'):
        assert type(params[key]) is bool, f'Nonboolean workload parameter: {key}'
    assert type(params['runner']) is list and type(environment['runner']) is list
    assert environment['runner'] == params['runner']
    assert all(type(v) is int for v in report['case_counts'].values()), 'Noninteger case count'
    label = params['network_label']
    assert type(label) is str and type(environment['network']) is str
    expected = {f'mux-protocol-v1; order={order}; parent={environment["workload_commit"]}; '
                'instrumented-derived=true; target-NODELAY=1; transport-only-shaping; requested-seed=20261211'
                for order in ('normal','reverse')}
    assert label in expected and environment['network'] == label, 'Diagnostic network label mismatch'
    result, = report['results']
    assert type(result['run']) is int
    assert all(type(v) is int for v in result['counts'].values()), 'Noninteger workload count'

    def integer_fields(row, keys):
        assert all(type(row[k]) is int and row[k] >= 0 for k in keys), 'Invalid integer report metadata'

    def finite_fields(row, keys):
        assert all(type(row[k]) in (int,float) and math.isfinite(row[k]) for k in keys), 'Nonfinite or nonnumeric report timestamp'

    assert result['workload_start_unix_ns'] > 0
    finite_fields(result, ('workload_start_monotonic_seconds',))
    for row in result['request_trace']:
        integer_fields(row, ('worker','index','proxy_source_port'))
        assert 1 <= row['proxy_source_port'] <= 65535
        finite_fields(row, ('start_ms','connect_ms','send_ms','echo_ms','echo_total_ms','close_ms','complete_ms'))
    for row in result['bulk']:
        integer_fields(row, ('worker','bytes'))
        finite_fields(row, ('seconds','close_ms','start_ms','complete_ms'))
    bulk = result['bulk_trace']
    assert type(bulk) is list and len(bulk) == 2, 'Two bulk trace records required'
    for row in bulk:
        integer_fields(row, ('worker','bytes','proxy_source_port'))
        assert row['status'] == 'passed' and row['stage'] == 'complete' and row['bytes'] == 4194304
        assert 1 <= row['proxy_source_port'] <= 65535
        finite_fields(row, ('connect_start_ms','connect_done_ms','transfer_start_ms','transfer_end_ms',
                            'close_start_ms','close_end_ms','complete_ms','seconds','close_ms'))
        for block in row['blocks']:
            integer_fields(block, ('index','bytes'))
            finite_fields(block, ('start_ms','send_done_ms','echo_done_ms'))
    assert {row['worker'] for row in bulk} == {0,1}, 'Bulk workers 0 and 1 required'
    echo = result['echo_trace']
    integer_fields(echo, ('active_connections','dropped_records','connections_seen','record_limit','records'))
    assert echo['truncated'] is False
    for row in echo['connections']:
        integer_fields(row, ('index','upstream_source_port','target_listen_port','tcp_nodelay_before',
                             'tcp_nodelay_after','recv_bytes','sent_bytes','trailer_bytes'))
        finite_fields(row, local.CONNECTION_TIMES)
        for event in row['events']:
            integer_fields(event, ('bytes',))
            finite_fields(event, ('start_seconds','done_seconds'))


def check_case(report, traces, identities, build, packets, coverage):
    validate_protocol_report(report)
    assert identities['protocol'] == 'mux-protocol-v1' and identities['status'] == 'built'
    assert identities['instrumented_derivative'] is True and identities['frozen_formal_binary_identity'] is False
    assert identities['sources'][build]['parent'] == report['environment']['workload_commit'] == PARENTS[build]
    assert identities['sources'][build]['binary_sha256'] == report['environment']['binary_sha256'], 'Actual workload binary hashes mismatch'
    assert set(report['environment']['binary_sha256']) == {'lantao-server','lantao-client'}
    assert identities['harness_commit'] == report['environment']['diagnostic_harness_commit']
    assert str(identities['run_id']) == report['environment']['workflow_run_id']
    assert str(identities['run_attempt']) == report['environment']['workflow_run_attempt'] == '1'
    assert {t['role'] for t in traces} == {'client','server'} and len(traces) == 2
    summaries = [validate_trace(t) for t in traces]
    roles = {t['role']:t for t in traces}
    clock = {s['role']:s['calibration'] for s in summaries}
    result, = report['results']
    origin = result['workload_start_unix_ns']/1e9
    decoded = local.parse(packets,origin)
    hello = {}
    for role,trace in roles.items():
        name = 'core_frame_tx' if role=='client' else 'core_frame_rx'
        rows = [e for e in trace['events'] if e['event']==name and e['c']==0]
        assert len(rows)==83 and len({e['path'] for e in rows})==83, 'All 83 HELLO paths must be observed on both sides'
        hello[role] = {e['path']:e for e in rows}
        ready_name = 'core_frame_rx' if role=='client' else 'core_frame_tx'
        ready = [e for e in trace['events'] if e['event']==ready_name and e['c']==1]
        assert len(ready)==83 and {e['path'] for e in ready}==set(hello[role]), 'Every HELLO needs READY metadata'
        assert len({(e['conn'],e['stream']) for e in rows}) == 83, 'HELLO paths must use distinct connection/stream identities'
        for e in trace['events']:
            if e['event'] in ('core_frame_tx','core_frame_rx'):
                bound = hello[role][e['path']]
                assert (e['conn'],e['stream']) == (bound['conn'],bound['stream']), 'Core identity differs from HELLO stream'
    assert set(hello['client'])==set(hello['server'])
    connections = {role:{c['conn']:c for c in t['connections']} for role,t in roles.items()}
    path_links = []
    pairs = set()
    for path,c in hello['client'].items():
        s = hello['server'][path]
        ct,st = connections['client'][c['conn']],connections['server'][s['conn']]
        assert ct['kind']==st['kind']=='transport' and endpoint(ct)==reverse(endpoint(st))
        assert c['stream']==s['stream']
        pairs.add((c['conn'],s['conn']))
        path_links.append(dict(path=path,client_conn=c['conn'],server_conn=s['conn'],stream=c['stream'],
                               client_hello_seq=c['seq'],server_hello_seq=s['seq']))
    physical = []
    for client_conn,server_conn in sorted(pairs):
        forward = endpoint(connections['client'][client_conn])
        group = [q for q in decoded if packet_tuple(q) in (forward,reverse(forward))]
        candidates = epochs(group,forward)
        compatible = []
        for i,epoch in enumerate(candidates):
            next_ms = candidates[i+1]['packets'][0]['ms'] if i+1<len(candidates) else math.inf
            okay = True
            for role,conn in (('client',client_conn),('server',server_conn)):
                raw = [e for e in roles[role]['events'] if e['conn']==conn and e['event'] in ('raw_tx','raw_rx') and e['c']]
                assert raw, 'No raw TCP acceptance metadata for physical stream'
                times = [(e['t_ns']+clock[role]['unix_minus_mono_ns'])/1e6-origin*1000 for e in raw]
                allowance = 1 + clock[role]['conservative_uncertainty_ns']/1e6
                okay &= min(times) >= epoch['packets'][0]['ms']-allowance and max(times) <= next_ms+allowance
            if okay: compatible.append(epoch)
        assert len(compatible)==1, 'Physical tuple/SYN incarnation mapping ambiguous'
        epoch, = compatible
        directions = tcp_observations(epoch,forward)
        for i,(sender,sconn,receiver,rconn) in enumerate((('client',client_conn,'server',server_conn),('server',server_conn,'client',client_conn))):
            tx = sum(e['c'] for e in roles[sender]['events'] if e['event']=='raw_tx' and e['conn']==sconn)
            rx = sum(e['c'] for e in roles[receiver]['events'] if e['event']=='raw_rx' and e['conn']==rconn)
            assert 0 < rx <= tx, 'Peer raw read exceeds sender raw accepted ciphertext'
            intervals = directions[i]['captured_payload_intervals']
            assert all(0 <= first < last <= tx for first,last in intervals), 'Captured TCP bytes exceed raw acceptance counter'
            maximum = max((last for first,last in intervals),default=0)
            directions[i].update(raw_sender_accepted_bytes=tx,raw_peer_read_bytes=rx,
                                 accepted_minus_peer_read_bytes=tx-rx,accepted_minus_captured_max=tx-maximum)
        physical.append(dict(client_conn=client_conn,server_conn=server_conn,tuple=list(forward),
                             syn_line=epoch['packets'][0]['line'],syn_ms=epoch['packets'][0]['ms'],
                             directions=directions))
    for role,position in (('client',0),('server',1)):
        paired = {pair[position] for pair in pairs}
        active = {e['conn'] for e in roles[role]['events'] if e['event'] in ('raw_tx','raw_rx') and e['c']}
        assert active == paired, 'Unassigned physical ciphertext connection'
    linked = links.validate_links(report,roles,clock,hello,coverage)
    return dict(status='metadata_integrity_passed',protocol='mux-protocol-v1',build=build,
                instrumented_derivative=True,frozen_formal_binary_identity=False,
                process_summaries=summaries,paths=path_links,physical_connections=physical,request_links=linked,
                limits=['Integrity and same-direction TCP alignment only; no release admission or formal latency estimate',
                        'Kernel accepted ciphertext is not proof of wire transmission or remote acknowledgment',
                        'TLS batch ciphertext bounds may include concurrent read-side TLS output; encrypted frame attribution remains bounded',
                        'First SACK observation is later than unknown original gap/loss/reordering onset',
                        'Captured payload intervals are observations; raw accepted but unseen suffixes are not assumed transmitted',
                        'send().await completion may occur after receiver consumption; channel residence is only bounded'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--report',type=Path,required=True)
    p.add_argument('--trace-dir',type=Path,required=True)
    p.add_argument('--identities',type=Path,required=True)
    p.add_argument('--build',choices=PARENTS,required=True)
    p.add_argument('--packets',type=Path,required=True)
    p.add_argument('--coverage',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a = p.parse_args()
    files = sorted(a.trace_dir.iterdir())
    assert len(files)==2 and all(f.is_file() and f.suffix=='.json' for f in files), 'Exactly two normally persisted process traces required'
    traces = [json.loads(f.read_text()) for f in files]
    assert all(f.name==f"{t['role']}-{t['pid']}.json" for f,t in zip(files,traces))
    identities = json.loads(a.identities.read_text())
    verify_provenance(a.identities.parent,identities)
    report = json.loads(a.report.read_text())
    for name,expected in identities['sources'][a.build]['binary_sha256'].items():
        assert digest(a.identities.parent/'derived'/a.build/name)==expected
    coverage = json.loads(a.coverage.read_text())
    assert coverage['status']=='complete_local_echo_byte_coverage'
    assert coverage['report_sha256']==digest(a.report) and coverage['decoded_tcp_sha256']==digest(a.packets)
    value = check_case(report,traces,identities,a.build,a.packets.read_text(),coverage)
    value['trace_sha256'] = {f.name:digest(f) for f in files}
    value['report_sha256'] = digest(a.report)
    value['decoded_tcp_sha256'] = digest(a.packets)
    with a.output.open('x') as out:
        json.dump(value,out,indent=2)
        out.write('\n')
    print(json.dumps({'status':value['status'],'paths':len(value['paths']),
                      'physical_connections':len(value['physical_connections'])}))


if __name__=='__main__':
    main()
