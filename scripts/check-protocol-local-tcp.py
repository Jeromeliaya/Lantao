#!/usr/bin/env python3
"""Offline local target payload coverage with strict TCP lifecycle identity.

Reads only decoded TCP text and JSON from separately labelled derived-binary
companions. Reuses lifecycle-v2 unchanged algorithms with a pinned source33
parent whose context validates the new exact source parents; no pcap is read.
Neither capture completeness nor diagnostic SUCCESS grants release admission.
"""
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
if not __debug__:
    raise RuntimeError('Do not run assertion-based evidence checks with Python optimization')
PARENT = Path(__file__).resolve().parent
PARENT_SHA256 = 'bb21cd281ac80d517e386887681008c3950e2049b7a5516f55f1e1ae398541ca'
parent_path = PARENT / 'protocol-capture-source33.py'
assert hashlib.sha256(parent_path.read_bytes()).hexdigest() == PARENT_SHA256
spec = importlib.util.spec_from_file_location('source33_capture_parent', parent_path)
parent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parent)
MODULUS = 1 << 32
CLOCK_TOLERANCE_MS = 1.0
CONNECTION_TIMES = ('start_seconds', 'eof_seconds', 'trailer_start_seconds',
                    'trailer_done_seconds', 'complete_seconds')


def validate_report(report):
    """Keep the whole source33 contract and validate the clocks used for identity."""
    parent.validate_report(report)
    result, = report['results']
    assert type(result['workload_start_unix_ns']) is int
    assert math.isfinite(result['workload_start_monotonic_seconds'])
    assert result['workload_start_monotonic_seconds'] > 0
    for c in result['echo_trace']['connections']:
        assert c['target_listen_port'] != c['upstream_source_port'], 'self-connected target tuple'
        assert all(math.isfinite(c[key]) for key in CONNECTION_TIMES), 'nonfinite application clock'
        previous = c['start_seconds']
        for event in c['events']:
            assert math.isfinite(event['start_seconds']) and math.isfinite(event['done_seconds'])
            assert previous <= event['start_seconds'] <= event['done_seconds'] <= c['complete_seconds'], 'application events outside ordered handler lifetime'
            previous = event['done_seconds']


def parse(text, origin):
    packets = []
    assert math.isfinite(origin), 'nonfinite unix origin'
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = parent.PACKET.fullmatch(line)
        assert match, f'unparsed TCP header at line {number}: {line}'
        src, sport, dst, dport, flags, body, length = match.groups()
        length = int(length)
        seq = re.search(r'\bseq (\d+)(?::(\d+))?', body)
        ack = re.search(r'\back (\d+)', body)
        assert 0 <= length < MODULUS, f'invalid payload length at line {number}'
        assert 1 <= int(sport) <= 65535 and 1 <= int(dport) <= 65535
        for value in ([seq[1]] + ([seq[2]] if seq[2] else []) if seq else []) + ([ack[1]] if ack else []):
            assert 0 <= int(value) < MODULUS, f'non-TCP sequence value at line {number}'
        if length:
            assert seq and seq[2], f'data without absolute sequence range at line {number}'
            assert (int(seq[2]) - int(seq[1])) % MODULUS == length, f'sequence/length mismatch at line {number}'
        if 'S' in flags or 'F' in flags or 'R' in flags:
            assert seq, f'SYN/FIN/RST without absolute sequence at line {number}'
        assert ('.' in flags) == bool(ack), f'ACK flag/header mismatch at line {number}'
        ms = (float(line.split(' ', 1)[0]) - origin) * 1000
        assert math.isfinite(ms), f'nonfinite packet clock at line {number}'
        packets.append(dict(line=number, raw=line, ms=ms, src=src, sport=int(sport),
                            dst=dst, dport=int(dport), flags=flags,
                            seq=int(seq[1]) if seq else None,
                            ack=int(ack[1]) if ack else None, length=length))
    assert packets, 'empty decoded TCP capture'
    return packets


def split_epochs(group, peer, target):
    """Same-ISN retransmits are allowed only before observed establishment."""
    epochs, seen_isns = [], set()
    current_isn = target_isn = None
    established = False
    handshake_line = None
    for previous, q in zip(group, group[1:]):
        assert previous['ms'] <= q['ms'], 'nonmonotonic target tuple timestamps'
    for q in group:
        if q['sport'] == peer and q['flags'] == 'S':
            assert q['length'] == 0, 'SYN payload unsupported for lifecycle identity'
            if not epochs or q['seq'] != current_isn:
                assert q['seq'] not in seen_isns, 'peer SYN ISN reused across incarnations'
                if epochs:
                    assert established, 'new incarnation before previous handshake established'
                    epochs[-1]['handshake_line'] = handshake_line
                seen_isns.add(q['seq'])
                current_isn, target_isn = q['seq'], None
                established, handshake_line = False, None
                epochs.append(dict(packets=[], peer_isn=current_isn))
            else:
                assert not established, 'same-ISN SYN after established lifecycle'
                assert not any(p['length'] or 'F' in p['flags'] or 'R' in p['flags'] for p in epochs[-1]['packets']), 'same-ISN SYN after data/termination'
            epochs[-1]['packets'].append(q)
            continue
        assert epochs, 'target tuple has packets before initial SYN'
        if 'S' in q['flags']:
            assert q['sport'] == target and q['flags'] == 'S.' and q['length'] == 0, 'unsupported target SYN handshake'
            assert not established, 'SYNACK after established lifecycle'
            assert q['ack'] == (current_isn + 1) % MODULUS, 'SYNACK does not acknowledge peer SYN'
            assert target_isn is None or target_isn == q['seq'], 'ambiguous target SYN ISN'
            target_isn = q['seq']
        else:
            assert target_isn is not None, 'target packet before observed SYNACK'
            if q['sport'] == peer and '.' in q['flags'] and q['ack'] == (target_isn + 1) % MODULUS and not established:
                established, handshake_line = True, q['line']
            assert established, 'data/control before observed completed handshake'
        epochs[-1]['packets'].append(q)
    assert epochs and established, 'missing completed target handshake'
    epochs[-1]['handshake_line'] = handshake_line
    return epochs


def packet_evidence(q):
    return {key: q[key] for key in ('line', 'ms', 'flags', 'seq', 'ack', 'length', 'raw')}


def closing_evidence(epoch, connection, reused):
    """Bind every observed FIN to the complete payload endpoint, then its ACK."""
    peer, target = connection['upstream_source_port'], connection['target_listen_port']
    evidence = []
    for source, destination, size in ((peer, target, connection['recv_bytes']),
                                       (target, peer, connection['sent_bytes'])):
        isns = {q['seq'] for q in epoch if q['sport'] == source and 'S' in q['flags']}
        assert len(isns) == 1, 'missing/ambiguous direction SYN'
        isn, = isns
        expected_fin = (isn + 1 + size) % MODULUS
        fins = [q for q in epoch if q['sport'] == source and 'F' in q['flags']]
        assert fins, 'missing lifecycle FIN'
        assert all('R' not in q['flags'] and 'S' not in q['flags'] and '.' in q['flags'] for q in fins), 'invalid lifecycle FIN flags'
        assert all((q['seq'] + q['length']) % MODULUS == expected_fin for q in fins), 'FIN does not follow complete direction payload'
        first_fin = min(fins, key=lambda q: q['line'])
        expected_ack = (expected_fin + 1) % MODULUS
        acks = [q for q in epoch if q['sport'] == destination and q['dport'] == source
                and q['line'] > first_fin['line'] and '.' in q['flags']
                and 'R' not in q['flags'] and 'S' not in q['flags'] and q['ack'] == expected_ack]
        assert acks, 'lifecycle FIN lacks matching ACK'
        first_ack = min(acks, key=lambda q: q['line'])
        evidence.append(dict(fin_from_port=source, direction_isn=isn,
                             expected_fin_seq=expected_fin, expected_ack=expected_ack,
                             fin_line=first_fin['line'], fin_ms=first_fin['ms'],
                             ack_line=first_ack['line'], ack_ms=first_ack['ms'],
                             fin_packets=[packet_evidence(q) for q in fins],
                             matching_ack_packets=[packet_evidence(q) for q in acks]))
    complete_line = max(e['ack_line'] for e in evidence)
    complete_ms = max(e['ack_ms'] for e in evidence)
    resets = [q for q in epoch if 'R' in q['flags']]
    if reused:
        assert not resets, 'RST in reused tuple lifecycle'
    for reset in resets:
        close, = [e for e in evidence if e['fin_from_port'] == reset['sport']]
        assert reset['line'] > complete_line and reset['ms'] >= complete_ms, 'RST before complete bidirectional FIN/ACK'
        assert reset['flags'] == 'R' and reset['length'] == 0, 'post-close RST must have no payload or other flags'
        assert reset['seq'] == close['expected_ack'], 'post-close RST has wrong sequence'
        assert all('R' in q['flags'] for q in epoch if q['line'] >= reset['line']), 'nonterminal post-close RST'
    return dict(evidence=evidence, complete_line=complete_line, complete_ms=complete_ms,
                termination='finack_complete_then_reset' if resets else 'finack_complete',
                post_close_resets=[packet_evidence(q) for q in resets])


def bind_application(epoch_info, connection, mono, closure, next_syn):
    """Check source order, without imposing an invented scheduling deadline.

    LocalEchoTrace starts after accept, samples EOF after recv(0), sends trailer,
    and marks complete before socketserver closes its request socket. A 1ms
    allowance covers sampled clock origins and decoded timestamp precision, not
    arbitrary handler/scheduler delay. Completed FIN/ACK bounds the final epoch.
    """
    epoch = epoch_info['packets']
    syn = epoch[0]
    times = {key: (connection[key] - mono) * 1000 for key in CONNECTION_TIMES}
    handshake = next(q for q in epoch if q['line'] == epoch_info['handshake_line'])
    peer_close, = [e for e in closure['evidence'] if e['fin_from_port'] == connection['upstream_source_port']]
    target_close, = [e for e in closure['evidence'] if e['fin_from_port'] == connection['target_listen_port']]
    margins = dict(syn_to_handler_start=times['start_seconds'] - syn['ms'],
                   handshake_to_handler_start=times['start_seconds'] - handshake['ms'],
                   peer_fin_to_eof=times['eof_seconds'] - peer_close['fin_ms'],
                   handler_complete_to_target_fin=target_close['fin_ms'] - times['complete_seconds'],
                   handler_complete_to_finack=closure['complete_ms'] - times['complete_seconds'])
    assert all(value >= -CLOCK_TOLERANCE_MS for value in margins.values()), f'application lifetime outside captured source/closure order: {margins}'
    assert all(syn['ms'] - CLOCK_TOLERANCE_MS <= value <= closure['complete_ms'] + CLOCK_TOLERANCE_MS for value in times.values()), 'application timestamps outside actual SYN/FINACK epoch'
    for q in epoch:
        if q['sport'] == connection['target_listen_port'] and q['length']:
            assert times['start_seconds'] <= q['ms'] + CLOCK_TOLERANCE_MS, 'target sent payload before handler start'
            offset = (q['seq'] - (target_close['direction_isn'] + 1)) % MODULUS
            if offset + q['length'] > connection['recv_bytes']:
                assert times['trailer_start_seconds'] <= q['ms'] + CLOCK_TOLERANCE_MS, 'target trailer before application trailer send'
    if next_syn is not None:
        assert times['complete_seconds'] < next_syn['ms'] - CLOCK_TOLERANCE_MS, 'application lifetime overlaps next SYN'
        assert closure['complete_line'] < next_syn['line'], 'lifecycle not closed before tuple reuse'
    return dict(application_times_ms=times, source_order_margins_ms=margins)


def verify_streams(report, text):
    result, = report['results']
    echo = result['echo_trace']
    assert echo['status'] == 'captured' and not echo['truncated']
    assert echo['dropped_records'] == 0 and echo['active_connections'] == 0
    connections = echo['connections']
    origin = result['workload_start_unix_ns'] / 1e9
    mono = result['workload_start_monotonic_seconds']
    packets = parse(text, origin)
    targets = {c['target_listen_port'] for c in connections}
    assert len(targets) == 1, 'one fixed target listener required'
    target, = targets
    peers = {c['upstream_source_port'] for c in connections}
    groups = {peer: [] for peer in peers}
    for q in packets:
        if q['src'] == q['dst'] == '127.0.0.1' and target in (q['sport'], q['dport']):
            peer = q['dport'] if q['sport'] == target else q['sport']
            assert peer in peers, 'decoded target connection absent from Echo trace'
            groups[peer].append(q)
    checked, lifecycles = [], []
    for peer, group in sorted(groups.items()):
        assert group, 'target tuple missing from decoded capture'
        epochs = split_epochs(group, peer, target)
        candidates = [c for c in connections if c['upstream_source_port'] == peer]
        assert len(epochs) == len(candidates), 'SYN incarnations do not match Echo connection count'
        seen = set()
        for index, info in enumerate(epochs):
            epoch = info['packets']
            syn = epoch[0]
            next_syn = epochs[index + 1]['packets'][0] if index + 1 < len(epochs) else None
            compatible = [c for c in candidates
                          if syn['ms'] <= (c['start_seconds'] - mono) * 1000 + CLOCK_TOLERANCE_MS
                          and (c['complete_seconds'] - mono) * 1000 <= epoch[-1]['ms'] + CLOCK_TOLERANCE_MS
                          and (next_syn is None or (c['complete_seconds'] - mono) * 1000 < next_syn['ms'] - CLOCK_TOLERANCE_MS)]
            assert len(compatible) == 1, 'ambiguous SYN/application lifetime mapping'
            connection, = compatible
            assert connection['index'] not in seen, 'Echo connection assigned to multiple incarnations'
            seen.add(connection['index'])
            closure = closing_evidence(epoch, connection, reused=len(epochs) > 1)
            binding = bind_application(info, connection, mono, closure, next_syn)
            single = {'results': [{'echo_trace': dict(echo, connections=[connection])}]}
            coverage = parent.verify_streams(single, '\n'.join(q['raw'] for q in epoch))
            assert coverage['echo_connections'] == 1 and coverage['directions'] == 2
            for row in coverage['checked']:
                row.update(lifecycle_syn_line=syn['line'], lifecycle_syn_ms=syn['ms'], peer_isn=syn['seq'])
            checked.extend(coverage['checked'])
            lifecycles.append(dict(connection=connection['index'], target_port=target, peer_port=peer,
                                   incarnation=index, peer_isn=syn['seq'], syn_line=syn['line'], syn_ms=syn['ms'],
                                   handshake_line=info['handshake_line'],
                                   next_syn_line=next_syn['line'] if next_syn else None,
                                   echo_start_ms=(connection['start_seconds'] - mono) * 1000,
                                   echo_complete_ms=(connection['complete_seconds'] - mono) * 1000,
                                   reused_tuple=len(epochs) > 1, closing_evidence=closure['evidence'],
                                   close_complete_line=closure['complete_line'], close_complete_ms=closure['complete_ms'],
                                   termination=closure['termination'], post_close_resets=closure['post_close_resets'], **binding))
        assert seen == {c['index'] for c in candidates}, 'unassigned Echo connection'
    assert len(checked) == 2 * len(connections)
    return dict(status='complete_local_echo_byte_coverage', echo_connections=len(connections),
                directions=len(checked), decoded_packets=len(packets), checked=checked,
                lifecycles=lifecycles, clock_tolerance_ms=CLOCK_TOLERANCE_MS,
                local_finack_complete_connections=len(lifecycles),
                post_close_reset_connections=sum(bool(e['post_close_resets']) for e in lifecycles),
                limits=['Checks decoded local target payload sequence coverage within globally distinct peer SYN incarnations',
                        '1ms allowance covers sampled monotonic/unix origin and decoded timestamp precision; no scheduling deadline is inferred',
                        'All local target FINs match exact direction payload endpoints and matching ACKs; reused tuples additionally exclude any RST',
                        'Nonreused zero-payload terminal RST is allowed only after complete bidirectional FIN/ACK and is explicitly retained',
                        'Payload values, encrypted transport completeness, MUX frame identity, scheduler causality and release admission are not established'])


def verify(report, text):
    validate_report(report)
    return verify_streams(report, text)


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--packets', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(json.loads(args.report.read_text()), args.packets.read_text())
    result['report_sha256'] = hashlib.sha256(args.report.read_bytes()).hexdigest()
    result['decoded_tcp_sha256'] = hashlib.sha256(args.packets.read_bytes()).hexdigest()
    with args.output.open('x') as output:
        output.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('checked','lifecycles')}))


if __name__ == '__main__':
    main()
