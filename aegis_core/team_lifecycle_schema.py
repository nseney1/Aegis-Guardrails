"""Lifecycle schema vocabulary, refusal types and record checks."""

from contextlib import contextmanager
import math
from types import MappingProxyType
import uuid

from aegis_core.team_lifecycle_refusal_advice import CONTINUATION_ADVICE, MAX_CONTINUATION_REASON_LENGTH
from aegis_core.team_mailbox_primitives import SHA256, bounded_tree, fields, integer, matching, SLUG

__all__ = [
    'CONTINUATION_REASONS',
    'GATES',
    'ID_MAPS',
    'INITIAL_ENVELOPE',
    'JOURNAL',
    'LIST_FIELDS',
    'LifecycleRefusal',
    'MAP_FIELDS',
    'MAX_BYTES',
    'MAX_EVENTS',
    'MAX_REQUESTS',
    'MAX_STATE_BYTES',
    'NULL_MAPS',
    'OPTIONAL_ROLES',
    'PERMISSIONS',
    'POLICY',
    'PROVIDER_STATES',
    'REQUEST',
    'REQUEST_INSPECTION',
    'ROLES',
    'SMALL_CHANGE_PLAN',
    'STRING_FIELDS',
    'UINT64',
    'ZERO',
    'actor_for',
    'event_fields',
    'initial_channel',
    'initial_process',
    'optional_path_check',
    'policy_field',
    'require',
    'shape',
]


class LifecycleRefusal(ValueError):
    """Fixed refusal envelope, including a closed policy-field vocabulary."""

    def __init__(self, code='invalid_record', *, field=None):
        if type(code) is not str or field is not None and type(field) is not str:
            raise LifecycleRefusal()
        self.code, self.field, self.reason = code, field, 'lifecycle refused: ' + code
        self.next_action = (
            'Supply a qualified host-authority port before retrying.'
            if code == 'unqualified'
            else 'Reconcile the lifecycle input and canonical history before retrying.'
        )
        super().__init__(self.reason)

    def as_dict(self):
        require(isinstance(self, LifecycleRefusal))
        cause = getattr(self, 'continuation_reason', None)
        return dict(
            state='refused',
            code=self.code,
            reason=self.reason,
            next_action=self.next_action,
            field=self.field,
            **({'continuation_reason': cause} if type(cause) is str and cause in _CONTINUATION_REASONS else {}),
        )


_CONTINUATION_REASONS = frozenset(CONTINUATION_ADVICE)


def require(condition, message=''):
    if type(message) is not str or type(condition) is not bool and not (type(condition) is list and not condition):
        raise LifecycleRefusal()
    if not condition:
        error = LifecycleRefusal()
        error.continuation_reason = (
            message
            if len(message) <= MAX_CONTINUATION_REASON_LENGTH and message in _CONTINUATION_REASONS
            else error.reason
        )
        error.next_action = CONTINUATION_ADVICE.get(error.continuation_reason, error.next_action)
        raise error


def optional_path_check(value):
    require(value is None or callable(value))


MAX_STATE_BYTES = 64 * 1024 * 1024

_MAP_FIELDS = frozenset(
    {
        'event',
        'custody',
        'continuation',
        'profile',
        'actors',
        'current',
        'successors',
        'requests',
        'consumed',
        'receipts',
        'meters',
        'request',
        'intent',
        'start',
        'terminal',
        'admission',
        'association',
        'initial_bootstrap',
        'genesis',
        'creations',
        'small_change',
        'registration',
        'envelope',
        'value',
        'cancellation',
        'resolution',
        'provider_handle',
    }
)

_NULL_MAPS = frozenset(
    {'intent', 'start', 'terminal', 'admission', 'association', 'cancellation', 'resolution', 'provider_handle'}
)

_LIST_FIELDS = frozenset(
    {
        'decisions',
        'delegated_decisions',
        'observations',
        'results',
        'dispositions',
        'successions',
        'reservations',
        'writing_lanes',
    }
)

_ID_MAPS = frozenset({'actors', 'current', 'successors', 'requests', 'consumed', 'receipts', 'meters', 'creations'})

_STRING_FIELDS = frozenset(
    {
        'id',
        'actor',
        'actor_cid',
        'cid',
        'role',
        'type',
        'decision',
        'provider_state',
        'outcome',
        'kind',
        'verdict',
        'status',
        'subject',
        'predecessor',
        'request_id',
        'delegation_id',
        'intent_id',
        'original_actor',
    }
)


def _shape(value):
    bounded_tree(value, limit=MAX_STATE_BYTES)
    pending = [(value, None)]
    while pending:
        item, context = pending.pop()
        if type(item) is list:
            pending.extend((entry, None) for entry in item)
        elif type(item) is dict:
            # Identity-map keys are data, even when they spell schema labels.
            if context in _ID_MAPS:
                pending.extend((entry, None) for entry in item.values())
                continue
            if 'request' in item and 'raw' in item:
                require(type(item['raw']) is dict)
                require(
                    all(
                        item.get(key) is None or type(item[key]) is dict
                        for key in ('review', 'delivery', 'wait', 'read', 'routed')
                    )
                )
            for key, child in item.items():
                if key in _MAP_FIELDS:
                    require(type(child) is dict or child is None and key in _NULL_MAPS)
                if key in _LIST_FIELDS:
                    require(type(child) is list and all(type(entry) is dict for entry in child))
                    require(key != 'writing_lanes' or len(child) > 0)
                if key in _STRING_FIELDS:
                    require(type(child) is str)
                if key in {'current', 'successors'}:
                    require(all(type(entry) is str for entry in child.values()))
                if key in {'actors', 'requests', 'receipts', 'meters', 'creations'}:
                    require(all(type(entry) is dict for entry in child.values()))
                if key == 'consumed':
                    require(all(type(entry) is int for entry in child.values()))
                if key == 'request' and 'authority' in child:
                    require(type(child['authority']) is str)
                if key in {'sequence', 'generation'}:
                    require(type(child) is int)
                if key == 'active_seconds':
                    require(type(child) in (int, float) and math.isfinite(child))
                pending.append((child, key))


@contextmanager
def policy_field(name):
    require(type(name) is str and name in {'schema', 'source', 'authority', 'actors', 'current', 'successors'})
    try:
        yield
    except (ValueError, KeyError, OSError):
        raise LifecycleRefusal('invalid_policy', field=name) from None


POLICY = 'aegis.lifecycle-policy/v1'

REQUEST = 'aegis.lifecycle-request/v1'

SMALL_CHANGE_PLAN = 'aegis.small-change-plan/v1'

REQUEST_INSPECTION = 'aegis.request-inspection/v1'

JOURNAL = 'aegis.lifecycle-event/v1'

ZERO = '0' * 64

MAX_EVENTS = 10000

MAX_REQUESTS = 256

MAX_BYTES = 1048576

ROLES = frozenset({'root', 'router', 'coordinator', 'operator', 'reviewer', 'decider'})

OPTIONAL_ROLES = frozenset({'decider'})  # Policies written before the Decider role remain valid.

INITIAL_ENVELOPE = 'aegis.initial-bootstrap-envelope/v1'

UINT64 = (1 << 64) - 1

PERMISSIONS = MappingProxyType({
    'publish': frozenset({'coordinator', 'router'}),
    'read': frozenset({'router', 'coordinator', 'operator', 'reviewer'}),
    'route': frozenset({'router'}),
    'decision': frozenset({'root'}),
    'delegated_decision': frozenset({'decider'}),
    'admit': frozenset({'operator'}),
    'wait': frozenset({'operator'}),
    'intent': frozenset({'operator'}),
    'start': frozenset({'operator'}),
    'terminal': frozenset({'operator'}),
    'meter': frozenset({'operator'}),
    'review': frozenset({'reviewer'}),
    'delivery': frozenset({'coordinator'}),
    'disposition': frozenset({'coordinator'}),
    'resolve': frozenset({'coordinator'}),
    'succeed': ROLES,
    'associate': frozenset({'operator'}),
    'observe': frozenset({'operator'}),
    'cancel_attempt': frozenset({'operator'}),
    'small_change_plan': frozenset({'coordinator', 'router'}),
    'small_change_decision': frozenset({'root'}),
    'small_change_admit': frozenset({'operator'}),
})

GATES = {'source', 'capability', 'lease', 'capacity', 'observer', 'job'}

PROVIDER_STATES = {
    'not_started',
    'running',
    'disconnected',
    'ambiguous',
    'cancel_requested',
    'cancelled',
    'passed',
    'failed',
    'unknown',
}


def _initial_process(value):
    fields(value, {'boot_id', 'pid_namespace', 'pid', 'start_ticks'})
    boot = value['boot_id']
    require(isinstance(boot, str) and str(uuid.UUID(boot)) == boot)
    integer(value['pid'], 'bootstrap process id', maximum=2147483647)
    for name in ('pid_namespace', 'start_ticks'):
        integer(value[name], 'bootstrap ' + name, maximum=UINT64)


def _initial_channel(value):
    fields(
        value,
        {
            'schema',
            'runtime_instance',
            'appserver_instance',
            'control_peer_instance',
            'read_pipe_inode',
            'write_pipe_inode',
            'epoch',
            'deployment_sha256',
            'runtime_executable_sha256',
            'host_source_closure_sha256',
            'role_ceiling_sha256',
        },
    )
    require(value['schema'] == 'aegis.host-channel-witness/v1')
    for name in ('runtime_instance', 'appserver_instance', 'control_peer_instance'):
        _initial_process(value[name])
    for name in ('read_pipe_inode', 'write_pipe_inode', 'epoch'):
        integer(value[name], 'bootstrap ' + name, maximum=UINT64)
    require(value['read_pipe_inode'] != value['write_pipe_inode'])
    for name in ('deployment_sha256', 'runtime_executable_sha256', 'host_source_closure_sha256', 'role_ceiling_sha256'):
        matching(value[name], SHA256, 'bootstrap ' + name)


def _actor_for(policy, state, envelope):
    fields(envelope, {'id', 'actor', 'generation', 'custody', 'event'})
    matching(envelope['id'], SLUG, 'event id')
    cid = envelope['actor']
    require(isinstance(cid, str) and cid in policy['actors'])
    actor = policy['actors'][cid]
    require(type(envelope['generation']) is int and envelope['generation'] == actor['generation'])
    fields(envelope['custody'], {'cid', 'generation'})
    root = state['current']['root']
    require(envelope['custody'] == {'cid': root, 'generation': policy['actors'][root]['generation']})
    event = envelope['event']
    require(isinstance(event, dict) and isinstance(event.get('type'), str))
    kind = event['type']
    require(kind in PERMISSIONS)
    require(actor['role'] in PERMISSIONS[kind])
    if kind != 'succeed':
        require(state['current'].get(actor['role']) == cid)
    return (cid, actor, event)


def event_fields(event, kind):
    common = {'type', 'request_id', 'request_sha256'}
    extra = {
        'decision': {'decision', 'reason'},
        'read': set(),
        'route': {'to'},
        'admit': {'source', 'gates'},
        'wait': {'reason'},
        'intent': {'intent_id'},
        'start': {'intent_id'},
        'terminal': {'result'},
        'review': {'result_sha256', 'source', 'verdict', 'evidence'},
        'delivery': {'evidence'},
        'disposition': {'status', 'resolution'},
        'resolve': {'blocker_sha256', 'resolution'},
        'associate': {'association'},
        'observe': {'intent_id', 'association_sha256', 'observation'},
        'cancel_attempt': {'intent_id', 'association_sha256', 'reason'},
        'delegated_decision': {'delegation_id', 'delegation_sha256', 'commit', 'review', 'decision', 'reason'},
        'small_change_plan': {'proposal', 'participants'},
        'small_change_decision': {'plan_sha256', 'decision', 'reason'},
        'small_change_admit': {'plan_sha256', 'decision_sha256', 'source', 'participants', 'checks', 'gates'},
    }
    # An authorized actor can still submit malformed payloads. Validate the
    # event's closed field set before dereferencing any payload fields.
    fields(event, common | extra[kind])


CONTINUATION_REASONS = _CONTINUATION_REASONS

ID_MAPS = _ID_MAPS

LIST_FIELDS = _LIST_FIELDS

MAP_FIELDS = _MAP_FIELDS

NULL_MAPS = _NULL_MAPS

STRING_FIELDS = _STRING_FIELDS

actor_for = _actor_for

initial_channel = _initial_channel

initial_process = _initial_process

shape = _shape
