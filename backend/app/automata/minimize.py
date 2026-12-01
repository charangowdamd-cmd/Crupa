"""DFA minimisation using Hopcroft's partition refinement algorithm."""

from __future__ import annotations

from collections import deque

from .dfa import DFA


def _reachable_states(dfa: DFA) -> set[str]:
    visited: set[str] = {dfa.start_state}
    queue = deque([dfa.start_state])
    while queue:
        state = queue.popleft()
        for sym in dfa.alphabet:
            nxt = dfa.transitions[state][sym]
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def minimize_dfa(dfa: DFA) -> DFA:
    """Return an equivalent minimal DFA with unreachable states removed."""
    reachable = _reachable_states(dfa)
    acc = frozenset(reachable & dfa.accepting_states)
    non_acc = frozenset(reachable - dfa.accepting_states)

    partitions: list[frozenset[str]] = [p for p in (acc, non_acc) if p]
    worklist: deque[frozenset[str]] = deque(
        [acc] if (acc and non_acc and len(acc) <= len(non_acc)) else ([non_acc] if (acc and non_acc) else partitions)
    )

    sorted_alphabet = sorted(dfa.alphabet)

    while worklist:
        splitter = worklist.popleft()
        for sym in sorted_alphabet:
            predecessors = {
                s for s in reachable if dfa.transitions[s][sym] in splitter
            }
            if not predecessors:
                continue

            next_partitions: list[frozenset[str]] = []
            for block in partitions:
                inter = block & predecessors
                diff = block - predecessors
                if inter and diff:
                    next_partitions.extend([inter, diff])
                    if block in worklist:
                        worklist.remove(block)
                        worklist.extend([inter, diff])
                    elif len(inter) <= len(diff):
                        worklist.append(inter)
                    else:
                        worklist.append(diff)
                else:
                    next_partitions.append(block)
            partitions = next_partitions

    # Map each reachable state to its partition, then name partitions in BFS order from start_state
    state_to_block: dict[str, frozenset[str]] = {}
    for block in partitions:
        for s in block:
            state_to_block[s] = block

    start_block = state_to_block[dfa.start_state]
    block_to_name: dict[frozenset[str], str] = {start_block: "q0"}
    bfs: deque[frozenset[str]] = deque([start_block])
    min_transitions: dict[str, dict[str, str]] = {}
    min_accepting: set[str] = set()

    while bfs:
        block = bfs.popleft()
        name = block_to_name[block]
        rep = next(iter(block))
        if rep in dfa.accepting_states:
            min_accepting.add(name)
        row: dict[str, str] = {}
        for sym in sorted_alphabet:
            target_block = state_to_block[dfa.transitions[rep][sym]]
            if target_block not in block_to_name:
                block_to_name[target_block] = f"q{len(block_to_name)}"
                bfs.append(target_block)
            row[sym] = block_to_name[target_block]
        min_transitions[name] = row

    return DFA(
        states=frozenset(block_to_name.values()),
        alphabet=dfa.alphabet,
        transitions=min_transitions,
        start_state="q0",
        accepting_states=frozenset(min_accepting),
    )
