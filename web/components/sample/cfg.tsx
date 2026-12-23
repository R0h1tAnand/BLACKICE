"use client";

import "@xyflow/react/dist/base.css";

import dagre from "@dagrejs/dagre";
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useMemo } from "react";

import { hex } from "@/lib/format";
import type { FunctionDetail } from "@/lib/types";

const WIDTH = 320;
const LINE = 16;
const SHOWN = 10;

type Data = { start: number; lines: string[]; more: number };
type Card = Node<Data, "block">;

function BlockNode({ data }: NodeProps<Card>) {
  return (
    <div className="block-node">
      <Handle type="target" position={Position.Top} />
      <strong className="mono">{hex(data.start)}</strong>
      {data.lines.map((line) => (
        <span key={line} className="mono">
          {line.replace(/^[0-9a-f]+ {2}/, "")}
        </span>
      ))}
      {data.more > 0 && <em>{data.more} more instructions</em>}
      <Handle type="source" position={Position.Bottom} />
    </div>
  );
}
const nodeTypes = { block: BlockNode };

function layout(detail: FunctionDetail) {
  const graph = new dagre.graphlib.Graph().setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: "TB", nodesep: 32, ranksep: 40 });
  const starts = new Set(detail.blocks.map((b) => b.start));
  const height = (n: number) => 36 + Math.min(n, SHOWN + 1) * LINE;
  for (const b of detail.blocks) {
    graph.setNode(String(b.start), { width: WIDTH, height: height(b.instructions.length) });
  }
  const edges: Edge[] = [];
  for (const b of detail.blocks) {
    for (const next of new Set(b.successors.filter((s) => starts.has(s)))) {
      graph.setEdge(String(b.start), String(next));
      edges.push({
        id: `${b.start}>${next}`,
        source: String(b.start),
        target: String(next),
        type: "smoothstep",
        // A jump backwards is a loop; let it move.
        animated: next <= b.start,
      });
    }
  }
  dagre.layout(graph);
  const nodes: Card[] = detail.blocks.map((b) => {
    const { x, y } = graph.node(String(b.start));
    const h = height(b.instructions.length);
    return {
      id: String(b.start),
      type: "block",
      position: { x: x - WIDTH / 2, y: y - h / 2 },
      data: {
        start: b.start,
        lines: b.instructions.slice(0, SHOWN),
        more: Math.max(b.instructions.length - SHOWN, 0),
      },
      width: WIDTH,
      height: h,
    };
  });
  return { nodes, edges };
}

export function Cfg({ detail }: { detail: FunctionDetail }) {
  const { nodes, edges } = useMemo(() => layout(detail), [detail]);
  return (
    <div className="graph" aria-label={`Control flow of ${detail.name}`}>
      <ReactFlow
        key={detail.address}
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        nodesDraggable={false}
        nodesConnectable={false}
        preventScrolling={false}
        fitView
        fitViewOptions={{ maxZoom: 1, minZoom: 0.35, nodes: nodes.slice(0, 4) }}
        minZoom={0.15}
      >
        <Background gap={16} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
