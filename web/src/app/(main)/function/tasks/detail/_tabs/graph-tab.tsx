"use client";

import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import { startPolling } from "@/lib/polling";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  // Signature of the previous graph data: polling skips setState on identical data to avoid
  // rebuilding the whole graph (so dragging is not jarred by the 20s poll). Only render-affecting fields count.
  const sigRef = React.useRef("");

  React.useEffect(() => {
    sigRef.current = ""; // task switch: force the next refresh
    const poller = startPolling({
      ask: (signal) => api.explorationGraph(taskId, signal),
      apply: (g) => {
        const ns = g.nodes ?? [];
        const es = g.edges ?? [];
        const sig = JSON.stringify([
          ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
          es.map((e) => [e.src, e.dst, e.rel]),
        ]);
        if (sig === sigRef.current) return; // unchanged → do not rebuild
        sigRef.current = sig;
        setNodes(ns);
        setEdges(es);
      },
      delay: 20000,
    });
    return poller.stop;
  }, [taskId]);

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} taskId={taskId} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
