# SPDX-License-Identifier: GPL-2.0-or-later
"""Inclusive execution-hook ranges and ordered interval lookup."""

from __future__ import annotations

from typing import Tuple


class _IntervalNode:
    __slots__ = ('center', 'by_begin', 'by_end', 'left', 'right')

    def __init__(self, intervals):
        centers = sorted((begin + end) // 2 for begin, end, *_ in intervals)
        self.center = center = centers[len(centers) // 2]
        left, right, overlapping = [], [], []
        for interval in intervals:
            begin, end = interval[:2]
            if end < center:
                left.append(interval)
            elif begin > center:
                right.append(interval)
            else:
                overlapping.append(interval)
        self.by_begin = sorted(overlapping, key=lambda item: item[0])
        self.by_end = sorted(overlapping, key=lambda item: item[1], reverse=True)
        self.left = _IntervalNode(left) if left else None
        self.right = _IntervalNode(right) if right else None


class ExecHookIndex:
    """Linear storage; point queries preserve original callback order."""

    def __init__(self, registrations):
        self.registrations = registrations
        maximum = (1 << 64) - 1
        if any(not 0 <= bound <= maximum for reg in registrations
               for bound in (reg.begin, reg.end)):
            self.root = None  # Preserve unusual legacy Python bounds exactly.
            return
        intervals = [
            (begin, end, order, reg)
            for order, reg in enumerate(registrations)
            for begin, end in _exec_hook_ranges((reg,))
        ]
        self.root = _IntervalNode(intervals) if intervals else None

    def find(self, pc):
        if self.root is None or not 0 <= pc < 1 << 64:
            return tuple(reg for reg in self.registrations
                         if _address_in_range(pc, reg.begin, reg.end))
        matches = []
        node = self.root
        while node is not None:
            if pc <= node.center:
                for interval in node.by_begin:
                    if interval[0] > pc:
                        break
                    matches.append(interval)
                node = node.left if pc < node.center else None
            else:
                for interval in node.by_end:
                    if interval[1] < pc:
                        break
                    matches.append(interval)
                node = node.right
        if len(matches) == len(self.registrations):
            return self.registrations
        matches.sort(key=lambda item: item[2])
        return tuple(interval[3] for interval in matches)


def _exec_hook_ranges(registrations) -> Tuple[Tuple[int, int], ...]:
    """Normalize legacy inclusive/wrapping ranges for an optional native gate."""
    maximum = (1 << 64) - 1
    ranges = []
    for reg in registrations:
        begin, end = reg.begin, reg.end
        if not 0 <= begin <= maximum or not 0 <= end <= maximum:
            return ((0, maximum),)  # Keep unusual legacy bounds in Python.
        if begin == 1 and end == 0:
            return ((0, maximum),)
        if end == 0:
            ranges.append((begin, maximum))
        elif begin <= end:
            ranges.append((begin, end))
        else:
            ranges.extend(((0, end), (begin, maximum)))
    merged = []
    for begin, end in sorted(ranges):
        if merged and begin <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((begin, end))
    return tuple(merged)


def _address_in_range(address: int, begin: int, end: int) -> bool:
    if begin == 1 and end == 0:
        return True

    if end == 0:
        return address >= begin

    if begin <= end:
        return begin <= address <= end

    return address >= begin or address <= end
