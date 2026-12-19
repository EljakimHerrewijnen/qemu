"""Callback filtering is an optimization of existing hook range semantics."""

from types import SimpleNamespace
import random

import pytest

from qemu.hedgehog import Hedgehog, constants
from qemu.hedgehog.api import _address_in_range, _exec_hook_ranges
from qemu.hedgehog._hooks import ExecHookIndex
from test_hedgehog_api import FakeBackend


@pytest.mark.parametrize('pairs', [
    [(1, 0)], [(0, 0)], [(0, 7)], [(9, 3)],
    [(4, 9), (0, 3), (9, 12)], [(0, 2), (0, 2), (7, 9)],
    [(0, 0xFFFFFFFFFFFFFFFF)], [(-1, 0)], [(1 << 64, 0)], [],
])
def test_native_union_has_identical_membership(pairs):
    registrations = [SimpleNamespace(begin=a, end=b) for a, b in pairs]
    union = _exec_hook_ranges(registrations)
    unusual = any(not 0 <= v < 1 << 64 for pair in pairs for v in pair)
    for pc in [*range(32), (1 << 64) - 1]:
        legacy = any(_address_in_range(pc, a, b) for a, b in pairs)
        native = any(a <= pc <= b for a, b in union)
        assert native == legacy or unusual and native
    assert all(a <= b for a, b in union)
    assert all(union[i - 1][1] < union[i][0] for i in range(1, len(union)))


class FilterBackend(FakeBackend):
    def __init__(self):
        super().__init__()
        self.filters = {}

    def set_exec_hook_ranges(self, instruction, ranges):
        self.filters[instruction] = ranges
        return True


def test_coverage_keeps_global_observation_and_callbacks_keep_their_ranges():
    backend = FilterBackend()
    e = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0, backend=backend,
                 coverage=('block', 'insn'))
    observed = []
    e.hook_add(constants.HEDGEHOG_HOOK_CODE, lambda _e, pc, *_: observed.append(pc),
               begin=8, end=12)
    assert backend.filters == {False: ((0, (1 << 64) - 1),),
                               True: ((0, (1 << 64) - 1),)}
    for pc in (4, 8, 12, 16):
        e._dispatch_insn(pc)
    assert observed == [8, 12]
    assert e.get_coverage()['insn'] == {4, 8, 12, 16}
    e.close()


def test_callback_mutations_keep_current_dispatch_snapshot():
    e = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0, backend=FilterBackend())
    observed = []

    def first(_e, pc, *_):
        observed.append('first')
        e.hook_del(handle)
        e.hook_add(constants.HEDGEHOG_HOOK_CODE,
                   lambda *_: observed.append('new'), begin=8, end=8)

    handle = e.hook_add(constants.HEDGEHOG_HOOK_CODE, first, begin=8, end=8)
    e.hook_add(constants.HEDGEHOG_HOOK_CODE, lambda *_: observed.append('second'),
               begin=8, end=8)
    e._dispatch_insn(8)
    assert observed == ['first', 'second']
    e._dispatch_insn(8)
    assert observed == ['first', 'second', 'second', 'new']
    e.close()


def test_index_matches_legacy_order_across_overlaps_and_wrapping_ranges():
    rng = random.Random(814)
    maximum = (1 << 64) - 1
    for _ in range(100):
        pairs = [(1, 0), (0, 0), (maximum - 3, 4), (7, 7)]
        pairs += [(rng.randrange(64), rng.randrange(64)) for _ in range(60)]
        if rng.randrange(2):
            pairs.append((-1, 3))
        registrations = tuple(SimpleNamespace(begin=a, end=b) for a, b in pairs)
        index = ExecHookIndex(registrations)
        for pc in (*range(-1, 66), maximum - 3, maximum, maximum + 1):
            expected = tuple(reg for reg in registrations
                             if _address_in_range(pc, reg.begin, reg.end))
            assert index.find(pc) == expected


def test_indexed_callback_mutation_preserves_snapshot_and_combined_families():
    e = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0, backend=FilterBackend())
    observed = []
    family = constants.HEDGEHOG_HOOK_CODE | constants.HEDGEHOG_HOOK_BLOCK

    def first(*_):
        observed.append('first')
        e.hook_del(handle)
        e.hook_add(family, lambda *_: observed.append('new'), begin=8, end=8)

    handle = e.hook_add(family, first, begin=8, end=8)
    e.hook_add(family, lambda *_: observed.append('second'), begin=8, end=8)
    for address in range(32, 256, 8):
        e.hook_add(family, lambda *_: observed.append('outside'),
                   begin=address, end=address)
    e._dispatch_insn(8)
    assert observed == ['first', 'second']
    e._dispatch_tb(8)
    assert observed == ['first', 'second', 'second', 'new']
    e.close()
