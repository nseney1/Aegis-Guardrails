# SPDX-License-Identifier: Apache-2.0
import copy

from aegis_core.team_lifecycle_schema import INITIAL_ENVELOPE, UINT64, initial_channel, require
from aegis_core.team_mailbox_primitives import SLUG, fields, integer, matching

__all__ = ["reduce_initial"]


def reduce_initial(policy, state, envelope, *, digest, evidence, initial_key):
    """Validate inert bootstrap journal evidence, without authenticating a host."""
    fields(envelope, {'schema', 'id', 'event'})
    require(envelope['schema'] == INITIAL_ENVELOPE)
    matching(envelope['id'], SLUG, 'event id')
    event = envelope['event']
    require(isinstance(event, dict))
    if event.get('type') == 'initial_reservations':
        fields(event, {'type', 'approved_plan', 'channel_witness', 'reservations'})
        require(envelope['id'] == 'initial-genesis' and state['sequence'] == 0 and ('initial_bootstrap' not in state))
        evidence([event['approved_plan']])
        require(policy['authority'] == [event['approved_plan']])
        initial_channel(event['channel_witness'])
        channel_sha256 = digest(event['channel_witness'])
        rows = event['reservations']
        require(isinstance(rows, list) and 5 <= len(rows) <= 128)
        cids, sequences = ([], set())
        for row in rows:
            fields(row, {'schema', 'channel_instance_sha256', 'approved_plan_sha256', 'actor_cid', 'role',
                         'generation', 'profile_sha256', 'cap_seconds', 'reservation_sequence', 'expires_monotonic_ns'})
            require(row['schema'] == 'aegis.host-reservation-witness/v1')
            cid = row['actor_cid']
            matching(cid, SLUG, 'bootstrap actor CID')
            require(cid in policy['actors'])
            actor = policy['actors'][cid]
            integer(row['generation'], 'bootstrap generation', maximum=UINT64)
            integer(row['cap_seconds'], 'bootstrap cap', maximum=86400 if actor['role'] == 'root' else 3600)
            integer(row['reservation_sequence'], 'bootstrap reservation sequence', maximum=UINT64)
            integer(row['expires_monotonic_ns'], 'bootstrap reservation expiry', maximum=UINT64)
            require(row['role'] == actor['role'] and row['generation'] == actor['generation']
                    and row['profile_sha256'] == digest(actor['profile']) and row['cap_seconds'] == actor['cap_seconds']
                    and row['approved_plan_sha256'] == event['approved_plan']['sha256']
                    and row['channel_instance_sha256'] == channel_sha256)
            require(row['reservation_sequence'] not in sequences)
            sequences.add(row['reservation_sequence'])
            cids.append(cid)
        require(cids == sorted(policy['actors']))
        state['initial_bootstrap'] = {'genesis': {'envelope': copy.deepcopy(envelope)},
                                      'reservations': copy.deepcopy(rows), 'creations': {}}
        return
    require(event.get('type') == 'initial_creation')
    fields(event, {'type', 'genesis_event_sha256', 'approved_plan_sha256', 'reservation_set_sha256', 'actor_cid',
                   'role', 'generation', 'profile_sha256', 'cap_seconds', 'channel_instance_sha256',
                   'reservation_witness_sha256'})
    require('initial_bootstrap' in state)
    bootstrap = state['initial_bootstrap']
    cid = event['actor_cid']
    matching(cid, SLUG, 'bootstrap actor CID')
    require(cid in policy['current'].values())
    actor = policy['actors'][cid]
    require(state['current'].get(actor['role']) == cid)
    require(cid not in bootstrap['creations'])
    integer(event['generation'], 'bootstrap generation', maximum=UINT64)
    integer(event['cap_seconds'], 'bootstrap cap', maximum=86400 if actor['role'] == 'root' else 3600)
    row = next((row for row in bootstrap['reservations'] if row['actor_cid'] == cid), None)
    require(row is not None)
    expected = {name: row[name] for name in ('actor_cid', 'role', 'generation', 'profile_sha256',
                                            'cap_seconds', 'channel_instance_sha256', 'approved_plan_sha256')}
    expected.update(type='initial_creation', genesis_event_sha256=digest(bootstrap['genesis']['envelope']),
                    reservation_set_sha256=digest(bootstrap['reservations']), reservation_witness_sha256=digest(row))
    require(event == expected and envelope['id'] == initial_key(policy, cid))
    bootstrap['creations'][cid] = {'actor_cid': cid, 'envelope': copy.deepcopy(envelope)}
