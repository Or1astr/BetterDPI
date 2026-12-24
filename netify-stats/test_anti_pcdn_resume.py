"""An expired hit can narrow remeasurement, never directly authorize a drop."""
import unittest

from test_anti_pcdn_fast import Scenario, ct, fast, KIB
from anti_pcdn.firewall import handoff_growth_limits


class ResumeTests(unittest.TestCase):
    def prepare(self, count=4, *, hit=True, direction='original'):
        s = Scenario(0)
        self.add_members(s, count, 0, 11)
        original = s.burst()
        self.assertEqual(len(original), count)
        anchor = original[0]
        lease = dict(id=anchor['id'], ct_id=anchor['ct_id'], chain='independent',
                     state='installed', lan_direction=direction)
        s.observer.track_lease(anchor, lease)
        if hit:
            s.observer.confirm_upload(lease, 3.2)
        s.observer.suppress_many((r, 18) for r in original)
        s.metadata.clear()
        s.records.clear()
        return s, anchor

    @staticmethod
    def add_members(s, count, at, prefix, port=40000):
        for n in range(count):
            token = prefix * 1000 + at + n
            s.stream.metadata(token, now=at, other_ip='%d.%d.0.2' % (prefix, n+1),
                              local_port=port, other_port=22000+n, detected_protocol_name='Unknown')
            member = next(r for r in s.stream.engine.fast_metadata(at)
                          if r['peer'] == '%d.%d.0.2' % (prefix, n+1))
            s.metadata.append(member)
            s.records.append(dict(id=token, tuple=ct.flow_tuple(member), upload=700, download=80))

    def restart(self, s, at=132, count=3, prefix=12, port=40000, reverse=False):
        for stamp in range(4, at):
            s.poll(stamp)
        self.add_members(s, count, at, prefix, port)
        s.poll(at)
        for stamp in (at+1, at+2, at+3):
            if reverse and stamp == at+3:
                s.records[1]['download'] += 32 * KIB
            s.poll(stamp, 48*KIB, 512)
            proposals = s.observer.candidates(stamp, s.metadata)
            if stamp < at+3:
                self.assertFalse(any(r.get('threshold_basis') == fast.RESUMED for r in proposals))
        return [r for r in proposals if r.get('threshold_basis') == fast.RESUMED]

    def test_three_new_receivers_reprove_after_pause_without_transitive_authority(self):
        for count in (4, 8):  # History below and above its normal rotation floor.
            with self.subTest(count=count):
                s, anchor = self.prepare(count)
                cohort = anchor['cohort']
                original = s.observer.resume_hints[cohort].copy()
                rows = self.restart(s)
                self.assertEqual(len(rows), 3)
                self.assertFalse(s.observer.inline_proofs(135))
                self.assertNotIn(cohort, s.observer.confirmed)
                for row in rows:
                    self.assertEqual(row['anchor_lease'], 'independent')
                    self.assertEqual(row['metrics']['upload'], 432*KIB)
                    self.assertEqual(row['metrics']['supporting_peers'], 2)
                    check = dict(upload_bytes=row['connection_upload_bytes'],
                                 download_bytes=row['connection_download_bytes'], lan_direction='original')
                    minimum, maximum = handoff_growth_limits(row, check)
                    self.assertGreaterEqual(minimum, check['upload_bytes'] + 16*KIB)
                    self.assertLessEqual(maximum, check['download_bytes'] + KIB)
                    lease = dict(id=row['id'], chain='derived', state='installed', lan_direction='original')
                    s.observer.track_lease(row, lease)
                    self.assertNotIn('_witnessed', lease)
                    self.assertTrue(original['receivers'].issubset(lease['_handoff']['receivers']))
                    s.observer.confirm_upload(lease, 135.5)
                self.assertFalse(s.observer.confirmed)
                self.assertEqual(s.observer.resume_hints[cohort], original)

    def test_hint_has_no_authority_without_matching_fresh_evidence(self):
        for case, kwargs in (('too_few', dict(count=2)), ('old_networks', dict(prefix=11)),
                             ('port_changed', dict(port=45000)), ('reversed', dict(reverse=True)),
                             ('stale', dict(at=180)), ('opened_too_early', dict(at=47))):
            with self.subTest(case=case):
                s, _ = self.prepare()
                self.assertFalse(self.restart(s, **kwargs))

    def test_install_alone_reply_direction_and_revocations_do_not_authorize_restart(self):
        for reason in ('no_hit', 'reply', 'gap', 'protected_witness', 'protected_alias', 'release'):
            with self.subTest(reason=reason):
                s, anchor = self.prepare(hit=reason != 'no_hit',
                                         direction='reply' if reason == 'reply' else 'original')
                if reason == 'gap':
                    s.observer.reset('source_gap')
                elif reason == 'protected_witness':
                    s.observer.invalidate_witness(anchor['scope'], anchor['peer'])
                elif reason == 'protected_alias':
                    s.observer.revoke_history(dict(anchor, peer='13.1.1.1', guards=['protected_transport']))
                elif reason == 'release':
                    s.observer.reset('manual_release')
                self.assertFalse(s.observer.resume_hints)
                self.assertFalse(self.restart(s))

    def test_gap_after_candidate_and_wall_clock_restore_do_not_keep_hints(self):
        s, _ = self.prepare()
        self.assertTrue(self.restart(s))
        s.observer.poll(s.metadata, 142)
        self.assertFalse(s.observer.resume_hints)
        self.assertFalse(s.observer.candidates(142, s.metadata))


if __name__ == '__main__':
    unittest.main()
