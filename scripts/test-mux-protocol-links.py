#!/usr/bin/env python3
"""RAM-only unit fixtures for protocol-trace-links; no workload, network or evidence output.

The synthetic metadata intentionally has no environment, binary hashes, CI identity,
packet capture or encoded payload. It cannot serve as a check_case/provenance input.
"""
from collections import defaultdict
import copy
import importlib.util
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


links = load('unit_protocol_links', 'protocol-trace-links.py')
checker = load('unit_protocol_checker', 'check-mux-protocol-trace.py')
ORIGIN_NS = 1_000_000_000  # Arbitrary unit-relative origin, never a sampled clock.
CHUNK = 65_536
BULK = 4_194_304


class UnitFixture:
    """One finite 83-path metadata graph, with real DATA-envelope/chunk arithmetic."""
    def __init__(self):
        self.tick = 0
        self.conn = {'client': 1, 'server': 2}
        self.raw = {role: {'tx': 0, 'rx': 0} for role in self.conn}
        self.batch_id = defaultdict(int)
        self.offset = defaultdict(int)
        self.roles = {role: self.trace(role, pid) for role, pid in (('client', 91_001), ('server', 91_002))}
        self.report = {'unit_fixture': True, 'results': [{
            'workload_start_unix_ns': ORIGIN_NS, 'request_trace': [], 'bulk_trace': [],
            'echo_trace': {'connections': []},
        }]}
        self.coverage = {'unit_fixture': True, 'lifecycles': []}
        for role in self.roles:
            self.event(role, 'process_begin')
        self.add_connection('client', 1, 'transport', 45_000, 443)
        self.add_connection('server', 2, 'transport', 443, 45_000)
        for index in range(83):
            self.add_path(index)
        for role in self.roles:
            self.event(role, 'process_return')
        self.refresh()

    @staticmethod
    def trace(role, pid):
        return dict(unit_fixture=True, schema='mux-protocol-v1', role=role, pid=pid,
                    event_capacity=131_072, connection_capacity=4096,
                    overflow_events=0, overflow_connections=0, parser_errors=0,
                    complete=True, connections=[], events=[])

    def event(self, role, name, *, conn=0, stream=0, path=0, a=0, b=0, c=0, d=0, e=0):
        self.tick += 100_000
        rows = self.roles[role]['events']
        row = dict(event=name, seq=len(rows) + 1, t_ns=self.tick,
                   conn=conn, stream=stream, path=path, a=a, b=b, c=c, d=d, e=e)
        rows.append(row)
        return row

    def stream_event(self, role, name, stream, path, **fields):
        # The real MUX layer cannot see the HELLO path; only conn/stream identify it.
        if name in {'mux_read_begin','mux_read','credit_debit','channel_send_begin',
                    'mux_select','mux_batch_member','channel_send_end','mux_decode',
                    'mux_deliver_begin','mux_deliver_end','credit_update'}:
            path = 0
        return self.event(role, name, conn=self.conn[role], stream=stream, path=path, **fields)

    def add_connection(self, role, conn, kind, local_port, peer_port):
        self.roles[role]['connections'].append(dict(
            conn=conn, kind=kind, local_ip='127.0.0.1', local_port=local_port,
            peer_ip='127.0.0.1', peer_port=peer_port))
        return self.event(role, 'connection', conn=conn)

    def tls(self, role, name, batch, clear_bytes, outcome):
        return self.event(role, name, conn=self.conn[role], a=batch, b=clear_bytes,
                          c=self.raw[role]['tx'], d=self.raw[role]['rx'], e=outcome)

    def raw_event(self, role, direction, length):
        start = self.raw[role][direction]
        self.raw[role][direction] += length
        return self.event(role, 'raw_' + direction, conn=self.conn[role],
                          a=start, b=start + length, c=length)

    def frame(self, sender, stream, path, variant, size, detail=0, fin=0):
        """Every accepted byte is carried through all required observation boundaries.

        Cipher lengths are unit counters only. Each batch contains one Mux DATA;
        its core payload is at most CHUNK bytes, including split core envelopes.
        """
        receiver = 'server' if sender == 'client' else 'client'
        start = self.offset[sender, stream]
        end = start + size
        self.offset[sender, stream] = end
        tx = self.stream_event(sender, 'core_frame_tx', stream, path,
                               a=start, b=end, c=variant, d=detail, e=fin)
        for lo in range(start, end, CHUNK):
            hi = min(end, lo + CHUNK)
            length = hi - lo
            self.stream_event(sender, 'duplex_tx', stream, path, a=lo, b=hi, c=length)
            self.stream_event(sender, 'mux_read_begin', stream, path, a=lo, b=262_144)
            self.stream_event(sender, 'mux_read', stream, path, a=lo, b=hi, c=262_144)
            self.stream_event(sender, 'credit_debit', stream, path, a=length, b=262_144-length)
            self.stream_event(sender, 'channel_send_begin', stream, path, a=lo, b=hi)
            self.batch_id[sender] += 1
            batch = self.batch_id[sender]
            self.event(sender, 'mux_batch_begin', conn=self.conn[sender], a=batch)
            self.stream_event(sender, 'mux_select', stream, path, a=batch, b=lo, c=hi, d=1)
            self.stream_event(sender, 'mux_batch_member', stream, path, a=batch, b=lo, c=hi, d=1)
            # The await continuation can run after selection, or after a physical write.
            # Deliberately exercise that permitted ordering in every positive path.
            self.tls(sender, 'tls_write_begin', batch, length + 20, 0)
            self.raw_event(sender, 'tx', length + 42)
            self.tls(sender, 'tls_write_end', batch, length + 20, 1)
            self.tls(sender, 'tls_flush_begin', batch, length + 20, 0)
            self.tls(sender, 'tls_flush_end', batch, length + 20, 1)
            self.stream_event(sender, 'channel_send_end', stream, path, a=lo, b=hi, c=1)
            self.event(sender, 'mux_batch_end', conn=self.conn[sender], a=batch)
            self.raw_event(receiver, 'rx', length + 42)
            self.stream_event(receiver, 'mux_decode', stream, path, b=lo, c=hi, d=1)
            self.stream_event(receiver, 'mux_deliver_begin', stream, path, a=lo, b=hi)
            self.stream_event(receiver, 'mux_deliver_end', stream, path, a=lo, b=hi, c=1)
            self.stream_event(receiver, 'duplex_rx', stream, path, a=lo, b=hi, c=length)
            self.stream_event(sender, 'credit_update', stream, path, a=length, b=262_144)
        self.stream_event(receiver, 'core_frame_rx', stream, path,
                          a=start, b=end, c=variant, d=detail, e=fin)
        return tx

    def data_and_fin(self, sender, stream, path, total, initial=0):
        for offset in range(initial, total, CHUNK):
            length = min(CHUNK, total-offset)
            self.frame(sender, stream, path, 3, length + 25, detail=offset)
        # A separate empty DATA FIN is valid, and must not replace byte coverage.
        self.frame(sender, stream, path, 3, 25, detail=total, fin=1)

    def add_path(self, index):
        path, stream, peer = 1_000 + index, 1 + index, 10_000 + index
        socks, target = 100 + index, 200 + index
        total = 4 if index == 0 else 256 if index <= 80 else BULK
        initial = total if index <= 80 else 0
        accepted = self.add_connection('client', socks, 'socks', 1080, 30_000 + index)
        self.event('client', 'local_peer', conn=socks, a=peer)
        self.event('client', 'attach_begin', a=peer)
        self.stream_event('client', 'open_send_begin', stream, 0)
        self.stream_event('client', 'open_send_end', stream, 0, c=1)
        self.stream_event('client', 'attach_open', stream, 0, a=peer)
        self.stream_event('client', 'snapshot_begin', stream, 0, a=peer)
        self.stream_event('client', 'snapshot_end', stream, 0, a=peer, b=initial)
        self.stream_event('client', 'path_bind', stream, path, a=peer, b=1)
        self.stream_event('client', 'client_hello_begin', stream, path)
        # Fixed-size metadata observation; no Hello struct or secret bytes are encoded.
        self.frame('client', stream, path, 0, 192 + initial)
        self.stream_event('client', 'client_hello_end', stream, path)
        self.stream_event('server', 'server_hello', stream, path, a=1, b=initial)
        self.stream_event('server', 'server_prepare_begin', stream, path)
        self.event('server', 'target_connect_begin', path=path)
        self.event('server', 'target_connect_end', path=path)
        self.add_connection('server', target, 'target', 20_000 + index, 5000)
        target_event = self.event('server', 'target_path', conn=target, path=path)
        if initial:
            self.event('server', 'initial_deliver_begin', path=path, a=initial)
            self.event('server', 'initial_deliver_end', path=path, a=initial)
        self.stream_event('server', 'server_prepare_end', stream, path)
        self.stream_event('server', 'server_ready_begin', stream, path)
        self.frame('server', stream, path, 1, 17, detail=initial)
        self.stream_event('server', 'server_ready_end', stream, path, a=1)
        self.stream_event('server', 'carrier_begin', stream, path, a=20_000 + peer)
        self.stream_event('client', 'client_ready_read', stream, path, a=initial)
        self.event('client', 'attach_end', a=peer)
        self.stream_event('client', 'carrier_begin', stream, path, a=peer)
        self.data_and_fin('client', stream, path, total, initial=initial)
        self.data_and_fin('server', stream, path, total + 33)
        self.stream_event('client', 'carrier_end', stream, path, a=peer)
        self.stream_event('server', 'carrier_end', stream, path, a=20_000 + peer)
        end_ms = self.tick / 1e6 + 1
        self.report['results'][0]['echo_trace']['connections'].append(dict(
            index=index, upstream_source_port=20_000 + index, target_listen_port=5000,
            phase='warm-up' if index == 0 else 'workload', recv_bytes=total, sent_bytes=total + 33))
        self.coverage['lifecycles'].append(dict(connection=index, syn_line=10 * index + 1,
            syn_ms=target_event['t_ns']/1e6 - 0.25, close_complete_ms=end_ms))
        if 1 <= index <= 80:
            start_ms = accepted['t_ns']/1e6 - 0.25
            self.report['results'][0]['request_trace'].append(dict(
                worker=(index-1) % 4, index=(index-1)//4, proxy_source_port=30_000 + index,
                start_ms=start_ms, complete_ms=end_ms-start_ms, echo_total_ms=end_ms-start_ms))
        elif index > 80:
            self.report['results'][0]['bulk_trace'].append(dict(
                worker=index-81, status='passed', bytes=BULK, proxy_source_port=30_000+index,
                connect_start_ms=accepted['t_ns']/1e6-.25, complete_ms=end_ms))

    def refresh(self):
        """Deleting an observation must test a real link gap, not a generic seq gap."""
        self.clocks = {}
        self.hello = {}
        for role, trace in self.roles.items():
            for seq, event in enumerate(trace['events'], 1):
                event['seq'] = seq
            end = max(event['t_ns'] for event in trace['events']) + 1000
            trace['start_calibration'] = dict(mono_before_ns=0, unix_ns=ORIGIN_NS, mono_after_ns=0)
            trace['end_calibration'] = dict(mono_before_ns=end, unix_ns=ORIGIN_NS+end, mono_after_ns=end)
            self.clocks[role] = checker.calibration(trace)
            name = 'core_frame_tx' if role == 'client' else 'core_frame_rx'
            self.hello[role] = {e['path']: e for e in trace['events'] if e['event'] == name and e['c'] == 0}
        return self

    def validate_traces(self):
        self.refresh()
        return [checker.validate_trace(trace, unit_fixture=True) for trace in self.roles.values()]

    def validate_links(self):
        self.refresh()
        return links.validate_links(self.report, self.roles, self.clocks, self.hello, self.coverage)


class LinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.complete = UnitFixture()

    def fresh(self):
        return copy.deepcopy(self.complete)

    def one(self, f, role, name, *, path=None, predicate=lambda e: True):
        rows = [e for e in f.roles[role]['events'] if e['event'] == name
                and (path is None or e['path'] == path) and predicate(e)]
        self.assertEqual(len(rows), 1, (role, name, path, len(rows)))
        return rows[0]

    def remove(self, f, role, row):
        f.roles[role]['events'].remove(row)
        f.refresh()

    def test_complete_83_path_fixture_passes_trace_and_link_validation(self):
        f = self.fresh()
        summaries = f.validate_traces()
        value = f.validate_links()
        self.assertEqual({r['role'] for r in summaries}, {'client', 'server'})
        self.assertEqual(len(value['paths']), 83)
        self.assertEqual(len(value['requests']), 80)
        self.assertEqual(len({r['target_index'] for r in value['paths']}), 83)
        self.assertEqual({r['path'] for r in value['data']}, set(range(1000, 1083)))
        self.assertEqual({r['stream_bytes'][1]-r['stream_bytes'][0]-25
                          for r in value['data']}, {0, 33, 37, 289, CHUNK})
        self.assertNotIn('environment', f.report)
        self.assertTrue(f.report['unit_fixture'])

    def test_channel_send_continuation_after_selection_is_valid(self):
        f = self.fresh()
        for role, trace in f.roles.items():
            selections = [e for e in trace['events'] if e['event'] == 'mux_select']
            ends = {(e['conn'], e['stream'], e['a'], e['b']): e for e in trace['events'] if e['event'] == 'channel_send_end'}
            self.assertTrue(selections)
            for selected in selections:
                ended = ends[selected['conn'], selected['stream'], selected['b'], selected['c']]
                self.assertLess(selected['seq'], ended['seq'])
        f.validate_traces()
        self.assertEqual(len(f.validate_links()['requests']), 80)

    def test_delivery_completion_after_consumer_is_valid(self):
        f = self.fresh(); rows=f.roles['server']['events']
        ended=self.one(f,'server','mux_deliver_end',predicate=lambda e:e['stream']==2 and e['a']==0)
        consumed=self.one(f,'server','core_frame_rx',path=1001,predicate=lambda e:e['c']==0)
        rows.remove(ended); ended['t_ns']=consumed['t_ns']; rows.insert(rows.index(consumed)+1,ended)
        f.validate_traces()
        self.assertEqual(len(f.validate_links()['requests']),80)

    def test_missing_all_data_on_one_path_rejected_with_valid_trace_sequences(self):
        f = self.fresh()
        for trace in f.roles.values():
            trace['events'] = [e for e in trace['events'] if not
                (e['path'] == 1010 and e['event'] in ('core_frame_tx', 'core_frame_rx') and e['c'] == 3)]
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError, 'Missing complete DATA/FIN observations'):
            f.validate_links()

    def test_missing_snapshot_or_open_end_rejected(self):
        for name, path in (('snapshot_end', None), ('open_send_end', None)):
            with self.subTest(phase=name):
                f = self.fresh()
                row = self.one(f, 'client', name, path=path, predicate=lambda e: e['stream'] == 2)
                self.remove(f, 'client', row)
                f.validate_traces()
                with self.assertRaisesRegex(AssertionError, name): f.validate_links()

    def test_wrong_typed_phase_connection_or_stream_rejected(self):
        for role, name, field in (('client', 'client_hello_end', 'conn'),
                                  ('server', 'server_prepare_end', 'stream'),
                                  ('server', 'server_hello', 'conn')):
            with self.subTest(role=role, phase=name, field=field):
                f = self.fresh()
                row = self.one(f, role, name, path=1001)
                row[field] = 101 if field == 'conn' and role == 'client' else 201 if field == 'conn' else 500
                f.validate_traces()
                with self.assertRaisesRegex(AssertionError, 'Phase identity differs'):
                    f.validate_links()

    def test_missing_one_of_equal_65536_credit_debits_rejected(self):
        f = self.fresh()
        equal = [e for e in f.roles['client']['events'] if e['event'] == 'credit_debit'
                 and e['stream'] == 82 and e['a'] == CHUNK]
        self.assertGreater(len(equal), 2)
        self.remove(f, 'client', equal[1])
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError, 'credit debit'): f.validate_links()

    def test_missing_channel_send_end_rejected(self):
        f = self.fresh()
        row = self.one(f, 'client', 'channel_send_end', predicate=lambda e: e['stream'] == 2 and e['a'] == 0)
        self.remove(f, 'client', row)
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError, 'metadata byte interval'): f.validate_links()

    def test_failed_or_missing_tls_end_rejected(self):
        for name, delete in (('tls_write_end', False), ('tls_flush_end', False), ('tls_flush_end', True)):
            with self.subTest(phase=name, deleted=delete):
                f = self.fresh()
                row = self.one(f, 'client', name, predicate=lambda e: e['a'] == 1)
                if delete: self.remove(f, 'client', row)
                else: row['e'] = 2
                f.validate_traces()  # Generic schema permits a reported operation error.
                with self.assertRaisesRegex(AssertionError, 'TLS operation|tls_flush_end'):
                    f.validate_links()

    def test_deleted_remote_decode_or_delivery_rejected(self):
        for name in ('mux_decode', 'mux_deliver_begin', 'mux_deliver_end', 'duplex_rx'):
            with self.subTest(boundary=name):
                f = self.fresh()
                row = self.one(f, 'server', name, predicate=lambda e: e['stream'] == 2 and (e['b'] == 0 if name == 'mux_decode' else e['a'] == 0))
                self.remove(f, 'server', row)
                f.validate_traces()
                with self.assertRaisesRegex(AssertionError, 'metadata byte interval'):
                    f.validate_links()

    def test_stale_tls_snapshot_rejected_by_numeric_cipher_validation(self):
        f = self.fresh()
        row = self.one(f, 'client', 'tls_write_end', predicate=lambda e: e['a'] == 1)
        row['c'] -= 1
        # A monotonic but stale bound needs the raw-counter checker, not a fabricated
        # send-end/selection timing rule in the link helper.
        with self.assertRaisesRegex(AssertionError, 'TLS snapshot differs from serialized raw counters'):
            f.validate_traces()

    def test_missing_bulk_fin_rejected_without_generic_frame_gap(self):
        f = self.fresh()
        for role, name in (('client', 'core_frame_tx'), ('server', 'core_frame_rx')):
            row = self.one(f, role, name, path=1081, predicate=lambda e: e['c'] == 3 and e['e'] == 1)
            self.remove(f, role, row)
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError, 'Missing complete application FIN'): f.validate_links()

    def test_bulk_application_byte_hole_rejected(self):
        f = self.fresh()
        for role, name in (('client', 'core_frame_tx'), ('server', 'core_frame_rx')):
            row = self.one(f, role, name, path=1081, predicate=lambda e: e['c'] == 3 and e['d'] == 0)
            row['d'] = 1
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError, 'metadata byte interval'): f.validate_links()

    def test_core_record_identity_must_match_hello(self):
        for role, name, variant in (('server', 'core_frame_tx', 1),
                                    ('client', 'core_frame_rx', 1),
                                    ('client', 'core_frame_tx', 3),
                                    ('server', 'core_frame_rx', 3)):
            with self.subTest(role=role, boundary=name, variant=variant):
                f = self.fresh()
                other = 1002
                rows = [e for e in f.roles[role]['events']
                        if e['event'] == name and e['c'] == variant and e['path'] in (1001, other)]
                self.assertTrue(rows)
                for row in rows: row['path'] = other if row['path'] == 1001 else 1001
                f.validate_traces()
                with self.assertRaisesRegex(AssertionError, 'Core identity differs from HELLO stream'):
                    f.validate_links()

    def test_tls_cannot_precede_batch_members(self):
        for name in ('mux_select','mux_batch_member'):
            with self.subTest(boundary=name):
                f = self.fresh(); rows = f.roles['client']['events']
                row = self.one(f,'client',name,predicate=lambda e:e['a']==1)
                flush = self.one(f,'client','tls_flush_end',predicate=lambda e:e['a']==1)
                rows.remove(row); row['t_ns']=flush['t_ns']; rows.insert(rows.index(flush)+1,row)
                f.validate_traces()
                with self.assertRaisesRegex(AssertionError,'Physical batch order'): f.validate_links()

    def test_open_and_carrier_source_order_required(self):
        for role, first, last, path in (('client', 'open_send_end', 'attach_open', None),
                                       ('client', 'carrier_begin', 'carrier_end', 1001),
                                       ('server', 'carrier_begin', 'carrier_end', 1001)):
            with self.subTest(role=role, first=first):
                f = self.fresh()
                a = self.one(f, role, first, path=path, predicate=lambda e: e['stream'] == 2)
                b = self.one(f, role, last, path=path, predicate=lambda e: e['stream'] == 2)
                rows = f.roles[role]['events']; rows.remove(a)
                a['t_ns'] = b['t_ns']; rows.insert(rows.index(b)+1, a)
                f.validate_traces()
                with self.assertRaises(AssertionError): f.validate_links()

    def test_initial_delivery_must_be_inside_prepare(self):
        f = self.fresh()
        first = self.one(f, 'server', 'initial_deliver_begin', path=1001)
        last = self.one(f, 'server', 'initial_deliver_end', path=1001)
        prepared = self.one(f, 'server', 'server_prepare_end', path=1001)
        rows = f.roles['server']['events']
        for e in (first,last): rows.remove(e); e['t_ns'] = prepared['t_ns']
        insertion = rows.index(prepared)+1; rows[insertion:insertion] = [first,last]
        f.validate_traces()
        with self.assertRaises(AssertionError): f.validate_links()

    def test_channel_completion_cannot_precede_attempt(self):
        f = self.fresh(); rows = f.roles['client']['events']
        first = self.one(f,'client','channel_send_begin',predicate=lambda e:e['stream']==2 and e['a']==0)
        last = self.one(f,'client','channel_send_end',predicate=lambda e:e['stream']==2 and e['a']==0)
        rows.remove(last); last['t_ns']=first['t_ns']; rows.insert(rows.index(first),last)
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError,'Producer source order'): f.validate_links()

    def test_delivery_cannot_precede_decode(self):
        f = self.fresh(); rows = f.roles['server']['events']
        decoded = self.one(f,'server','mux_decode',predicate=lambda e:e['stream']==2 and e['b']==0)
        delivery = self.one(f,'server','mux_deliver_begin',predicate=lambda e:e['stream']==2 and e['a']==0)
        rows.remove(delivery); delivery['t_ns']=decoded['t_ns']; rows.insert(rows.index(decoded),delivery)
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError,'Receiver source order'): f.validate_links()

    def test_small_request_cannot_be_mapped_to_bulk_target(self):
        f = self.fresh()
        accepted = self.one(f,'client','connection',predicate=lambda e:e['conn']==181)
        f.report['results'][0]['request_trace'][0].update(
            proxy_source_port=30081,start_ms=accepted['t_ns']/1e6-.25,complete_ms=1000)
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError,'Small request target mismatch'): f.validate_links()

    def test_bulk_identity_and_presence_required(self):
        for missing in (False,True):
            with self.subTest(missing=missing):
                f = self.fresh(); result=f.report['results'][0]
                if missing: del result['bulk_trace']
                else: result['bulk_trace'][1]['proxy_source_port']=result['bulk_trace'][0]['proxy_source_port']
                f.validate_traces()
                with self.assertRaises((AssertionError,KeyError)): f.validate_links()

    def test_tls_clear_length_must_cover_observed_members(self):
        f = self.fresh()
        for e in f.roles['client']['events']:
            if e['event'].startswith('tls_') and e['a']==1: e['b']=1
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError,'TLS clear-byte length'): f.validate_links()

    def test_target_tuple_mutation_rejected(self):
        f = self.fresh()
        target = next(c for c in f.roles['server']['connections'] if c['conn'] == 201)
        target['local_port'] += 2000
        f.validate_traces()
        with self.assertRaisesRegex(AssertionError, 'path -> target SYN/Echo incarnation'): f.validate_links()


if __name__ == '__main__':
    unittest.main()
