//! Whole-program call graph - Ghidra's GraphFunctionCalls / FunctionGraph, natively.
//! Scans direct x86/x64 `CALL rel32` (0xe8) sites, maps each call site and target to
//! the function that contains it, and builds caller/callee edges plus a summary.
//! Addresses are file offsets, matching the rest of the analyzer.

use crate::functions::Function;

pub struct Node {
    pub callees: Vec<usize>, // function indices this one calls (deduped)
    pub callers: Vec<usize>, // function indices that call this one (deduped)
}

pub struct CallGraph {
    pub nodes: Vec<Node>, // parallel to the input `funcs`
    pub edges: usize,
    pub notes: Vec<String>,
}

impl CallGraph {
    pub fn is_root(&self, i: usize) -> bool {
        self.nodes[i].callers.is_empty()
    }
    pub fn is_leaf(&self, i: usize) -> bool {
        self.nodes[i].callees.is_empty()
    }
    pub fn is_recursive(&self, i: usize) -> bool {
        self.nodes[i].callees.contains(&i)
    }
}

/// Function indices sorted by address, for containment lookup.
struct Index {
    spans: Vec<(u64, u64, usize)>, // (start, end, func_index) sorted by start
}

impl Index {
    fn new(funcs: &[Function]) -> Self {
        let mut spans: Vec<(u64, u64, usize)> = funcs
            .iter()
            .enumerate()
            .map(|(i, f)| (f.addr, f.addr + f.size.max(1), i))
            .collect();
        spans.sort_by_key(|s| s.0);
        Index { spans }
    }

    /// The function containing file offset `o`, if any.
    fn containing(&self, o: u64) -> Option<usize> {
        // rightmost span whose start <= o
        let pos = self.spans.partition_point(|s| s.0 <= o);
        if pos == 0 {
            return None;
        }
        let (start, end, idx) = self.spans[pos - 1];
        (o >= start && o < end).then_some(idx)
    }
}

/// Build the call graph. `data` is the whole file; `funcs` is the discovered list.
pub fn build(data: &[u8], funcs: &[Function]) -> CallGraph {
    let mut nodes: Vec<Node> = (0..funcs.len()).map(|_| Node { callees: Vec::new(), callers: Vec::new() }).collect();
    let mut notes = Vec::new();
    if funcs.is_empty() || data.len() < 5 {
        return CallGraph { nodes, edges: 0, notes };
    }
    let index = Index::new(funcs);
    let mut edge_set: std::collections::HashSet<(usize, usize)> = std::collections::HashSet::new();
    let mut indirect = 0usize;

    let mut i = 0usize;
    while i + 5 <= data.len() {
        if data[i] == 0xe8 {
            let rel = i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]) as i64;
            let target = (i as i64 + 5) + rel;
            if target >= 0 && (target as u64) < data.len() as u64 {
                if let (Some(caller), Some(callee)) = (index.containing(i as u64), index.containing(target as u64)) {
                    edge_set.insert((caller, callee));
                }
            }
            i += 5;
            continue;
        }
        // register/memory-indirect calls cannot be resolved statically
        if data[i] == 0xff && (data[i + 1] & 0x38) == 0x10 {
            indirect += 1;
        }
        i += 1;
    }

    for &(caller, callee) in &edge_set {
        nodes[caller].callees.push(callee);
        nodes[callee].callers.push(caller);
    }
    for n in &mut nodes {
        n.callees.sort_unstable();
        n.callees.dedup();
        n.callers.sort_unstable();
        n.callers.dedup();
    }
    let edges = edge_set.len();
    if indirect > 0 {
        notes.push(format!("{indirect} indirect calls (register/memory) are not resolved in the graph"));
    }
    CallGraph { nodes, edges, notes }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, addr: u64, size: u64) -> Function {
        Function { name: name.into(), addr, size, symbol: true }
    }

    #[test]
    fn direct_call_edge() {
        // main at 0..16, helper at 16..32. A CALL at offset 0 to helper(16).
        let funcs = vec![f("main", 0, 16), f("helper", 16, 16)];
        // e8 rel32: at i=0, target = 0+5+rel = 16  => rel = 11
        let mut data = vec![0u8; 32];
        data[0] = 0xe8;
        data[1..5].copy_from_slice(&11i32.to_le_bytes());
        let g = build(&data, &funcs);
        assert_eq!(g.edges, 1);
        assert_eq!(g.nodes[0].callees, vec![1]); // main -> helper
        assert_eq!(g.nodes[1].callers, vec![0]); // helper <- main
        assert!(g.is_root(0) && !g.is_root(1));
        assert!(g.is_leaf(1) && !g.is_leaf(0));
    }

    #[test]
    fn recursion_detected() {
        // func at 0..16 calls itself: CALL at offset 8, target 0 => rel = -(8+5) = -13
        let funcs = vec![f("rec", 0, 16)];
        let mut data = vec![0x90u8; 16];
        data[8] = 0xe8;
        data[9..13].copy_from_slice(&(-13i32).to_le_bytes());
        let g = build(&data, &funcs);
        assert!(g.is_recursive(0));
    }

    #[test]
    fn containment_lookup() {
        let funcs = vec![f("a", 0, 10), f("b", 10, 10)];
        let idx = Index::new(&funcs);
        assert_eq!(idx.containing(5), Some(0));
        assert_eq!(idx.containing(10), Some(1));
        assert_eq!(idx.containing(100), None);
    }
}
