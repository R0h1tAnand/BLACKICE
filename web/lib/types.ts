export type Severity = "high" | "medium" | "low" | "info";

export type Evidence = { kind: string; location: string; excerpt: string };
export type Finding = {
  id: string;
  title: string;
  severity: Severity;
  source: string;
  description: string;
  category: string;
  attack: string[];
  evidence: Evidence[];
};
export type Summary = {
  sha256: string;
  name: string;
  created: string;
  size: number;
  kind: string;
  machine: string;
  score: number;
  high: number;
  medium: number;
  low: number;
  techniques: number;
  failed: string[];
};
export type Section = {
  name: string;
  address: number;
  virtual_size: number;
  raw_offset: number;
  raw_size: number;
  entropy: number;
  permissions: string;
};
export type PE = {
  md5: string;
  sha1: string;
  sha256: string;
  imphash: string;
  rich_hash: string;
  size: number;
  machine: string;
  bits: number;
  subsystem: string;
  kind: string;
  timestamp: string;
  image_base: number;
  entry_point: number;
  linker: string;
  signed: boolean;
  debug_path: string;
  dos: Record<string, number>;
  nt: Record<string, number>;
  mitigations: Record<string, boolean>;
  sections: Section[];
  imports: { dll: string; name: string; address: number; delayed: boolean }[];
  exports: { name: string; ordinal: number; address: number; forwarder: string }[];
  resources: {
    type: string;
    name: string;
    language: number;
    offset: number;
    size: number;
    entropy: number;
    magic: string;
  }[];
  tls_callbacks: number[];
  overlay_offset: number;
  overlay_size: number;
  entropy: number;
  entropy_map: number[];
};
export type IOC = { kind: string; value: string; location: string; origin: string };
export type Technique = {
  id: string;
  name: string;
  tactics: string[];
  severity: Severity;
  findings: string[];
};
export type FunctionRow = {
  address: number;
  name: string;
  size: number;
  score: number;
  reasons: string[];
  complexity: number;
};
export type FunctionDetail = {
  address: number;
  name: string;
  size: number;
  callers: number[];
  callees: number[];
  api_calls: { site: number; name: string; library: string }[];
  strings: { site: number; value: string }[];
  blocks: { start: number; end: number; instructions: string[]; successors: number[] }[];
  decompiled: string;
  score: number;
  reasons: string[];
};
export type Sample = {
  summary: Summary;
  pe: PE;
  findings: Finding[];
  iocs: IOC[];
  stages: { name: string; ok: boolean; detail: string }[];
  techniques: Technique[];
  functions: FunctionRow[];
  string_count: number;
  ioctls: {
    code: number;
    device: number;
    function: number;
    method: string;
    access: string;
    address: number;
  }[];
};
export type Comparison = {
  old: Summary;
  new: Summary;
  similarity: {
    score: number;
    parts: Record<string, number>;
    shared: Record<string, string[]>;
    same_imphash: boolean;
    same_rich_header: boolean;
  };
  diff: null | {
    similarity: number;
    unchanged: number;
    added: string[];
    removed: string[];
    changed: {
      old: number;
      new: number;
      name: string;
      similarity: number;
      added_calls: string[];
      removed_calls: string[];
      patch: string;
      security: string[];
    }[];
  };
};
