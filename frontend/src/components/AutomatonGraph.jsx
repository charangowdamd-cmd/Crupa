import { useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
} from "@xyflow/react";
import dagre from "dagre";

function StateNode({ data }) {
  const { label, isStart, isAccepting, isActive } = data;
  return (
    <div className="relative flex items-center justify-center">
      {isStart && (
        <span
          className="absolute -left-9 text-xs font-bold text-sky-400"
          title="Start state"
        >
          start →
        </span>
      )}
      <div
        className={`flex h-14 w-14 items-center justify-center rounded-full border-2 text-sm font-bold transition-all ${
          isActive
            ? "border-emerald-400 bg-emerald-500/30 text-emerald-100 shadow-lg shadow-emerald-500/30 scale-110"
            : isAccepting
              ? "border-amber-400 bg-slate-800 text-amber-200"
              : "border-slate-500 bg-slate-800 text-slate-100"
        } ${isAccepting ? "ring-2 ring-amber-400/70 ring-offset-2 ring-offset-slate-950" : ""}`}
      >
        {label}
      </div>
      <Handle type="target" position={Position.Left} className="!opacity-0" />
      <Handle type="source" position={Position.Right} className="!opacity-0" />
    </div>
  );
}

const NODE_TYPES = { stateNode: StateNode };

export default function AutomatonGraph({
  automaton,
  activeStates = [],
  lastTransition = null,
}) {
  const activeSet = useMemo(() => new Set(activeStates), [activeStates]);
  const stateCount = automaton?.states?.length || 0;

  const transitionCount = useMemo(() => {
    if (!automaton?.transitions) return 0;
    let count = 0;
    for (const row of Object.values(automaton.transitions)) {
      count += Object.keys(row).length;
    }
    return count;
  }, [automaton]);

  const { nodes, edges } = useMemo(() => {
    if (!automaton || stateCount > 40) return { nodes: [], edges: [] };

    const g = new dagre.graphlib.Graph();
    g.setDefaultEdgeLabel(() => ({}));
    g.setGraph({ rankdir: "LR", nodesep: 60, ranksep: 100 });

    const accepting = new Set(automaton.accepting_states || []);
    for (const st of automaton.states) {
      g.setNode(st, { width: 64, height: 64 });
    }

    // Merge multiple symbols between the same (src, dst) pair into one edge label
    const edgeMap = new Map();
    for (const [src, row] of Object.entries(automaton.transitions || {})) {
      for (const [sym, targets] of Object.entries(row)) {
        const dstList = Array.isArray(targets) ? targets : [targets];
        const symLabel = sym === "" ? "ε" : sym;
        for (const dst of dstList) {
          const key = `${src}__${dst}`;
          if (!edgeMap.has(key)) {
            edgeMap.set(key, { src, dst, symbols: [] });
          }
          edgeMap.get(key).symbols.push(symLabel);
        }
      }
    }

    for (const { src, dst } of edgeMap.values()) {
      if (src !== dst) {
        g.setEdge(src, dst);
      }
    }

    dagre.layout(g);

    const layoutNodes = automaton.states.map((st) => {
      const pos = g.node(st);
      return {
        id: st,
        type: "stateNode",
        position: { x: pos.x - 32, y: pos.y - 32 },
        data: {
          label: st,
          isStart: st === automaton.start_state,
          isAccepting: accepting.has(st),
          isActive: activeSet.has(st),
        },
      };
    });

    const layoutEdges = Array.from(edgeMap.entries()).map(([key, { src, dst, symbols }]) => {
      const isHighlighted =
        lastTransition &&
        lastTransition.from?.includes(src) &&
        lastTransition.to?.includes(dst);
      return {
        id: key,
        source: src,
        target: dst,
        label: symbols.join(", "),
        type: src === dst ? "smoothstep" : "default",
        animated: Boolean(isHighlighted),
        style: {
          stroke: isHighlighted ? "#34d399" : "#64748b",
          strokeWidth: isHighlighted ? 3 : 1.5,
        },
        labelStyle: {
          fill: isHighlighted ? "#6ee7b7" : "#cbd5e1",
          fontSize: 11,
          fontWeight: 600,
        },
        labelBgStyle: { fill: "#0f172a", fillOpacity: 0.9 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isHighlighted ? "#34d399" : "#64748b",
        },
      };
    });

    return { nodes: layoutNodes, edges: layoutEdges };
  }, [automaton, stateCount, activeSet, lastTransition]);

  if (!automaton) return null;

  if (stateCount > 40) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-6">
        <div className="text-sm font-semibold text-sky-300">
          Large Regex DFA Summary ({stateCount} states)
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Diagram omitted because the compiled DFA has more than 40 states.
        </p>
        <dl className="mt-4 grid grid-cols-2 sm:grid-cols-3 gap-4 text-xs">
          <div className="rounded bg-slate-950 p-3 border border-slate-800">
            <dt className="text-slate-400">States</dt>
            <dd className="mt-1 text-lg font-bold text-white">{stateCount}</dd>
          </div>
          <div className="rounded bg-slate-950 p-3 border border-slate-800">
            <dt className="text-slate-400">Transitions</dt>
            <dd className="mt-1 text-lg font-bold text-white">{transitionCount}</dd>
          </div>
          <div className="rounded bg-slate-950 p-3 border border-slate-800 col-span-2 sm:col-span-1">
            <dt className="text-slate-400">Pattern</dt>
            <dd className="mt-1 font-mono text-slate-200 break-all">{automaton.pattern || "—"}</dd>
          </div>
        </dl>
      </div>
    );
  }

  return (
    <div className="h-[360px] w-full rounded-lg border border-slate-800 bg-slate-950">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        fitView
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#1e293b" gap={16} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
