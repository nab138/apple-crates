// Derived from vphone-cli's KDKRecoveryFlow.swift (MIT, Lakr233), a port of ipsw#1372 at
// 7d81acd4b97e67c0a25b5ddc514ce2ad02e7d474 (MIT, blacktop): the data flow that finds the
// instructions consuming an ADRP's page.
use crate::image::Image;
use crate::instruction;
use crate::recovery::{Code, Function, Recovery, Reference};
use std::collections::{HashMap, HashSet};

pub(crate) struct FlowContext<'lt> {
    pub code: &'lt Code<'lt>,
    functions: Vec<Function>,
    starts: Vec<u64>,
    return_sites: HashMap<u64, Vec<u64>>,
    via_return: HashSet<u64>,
    adrp_function: u64,
    panic_addresses: HashSet<u64>,
}

impl<'lt> FlowContext<'lt> {
    fn new(code: &'lt Code<'lt>, functions: &[Function], image: &Image) -> Self {
        let mut functions: Vec<Function> = functions
            .iter()
            .filter(|function| code.section.contains(function.start))
            .copied()
            .collect();
        functions.sort_by_key(|function| function.start);
        let mut return_sites: HashMap<u64, Vec<u64>> = HashMap::new();
        for offset in (0..code.bytes.len().saturating_sub(3)).step_by(4) {
            let word = crate::bytes::get_u32(code.bytes, offset);
            let pc = code.section.address + offset as u64;
            if instruction::is_bl(word)
                && let Some(target) = instruction::branch(word, pc)
                && code.section.contains(target)
            {
                return_sites.entry(target).or_default().push(pc + 4);
            }
        }
        FlowContext {
            code,
            starts: functions.iter().map(|function| function.start).collect(),
            functions,
            return_sites,
            via_return: HashSet::new(),
            adrp_function: 0,
            panic_addresses: image
                .symbols
                .iter()
                .filter(|symbol| symbol.name == "_panic")
                .map(|symbol| symbol.value)
                .collect(),
        }
    }

    fn function(&self, address: u64) -> Option<Function> {
        let index = crate::bytes::upper_bound(&self.starts, address).checked_sub(1)?;
        Some(self.functions[index]).filter(|function| function.contains(address))
    }
}

type Returns = HashMap<u64, bool>;
type Visited = HashMap<u64, HashSet<u32>>;
type Usages = HashMap<u64, u64>;

fn merge(result: &mut Usages, usages: Usages) {
    result.extend(usages);
}

impl Recovery<'_> {
    /// The OFF12 references that complete the ADRPs at `adrps` (address to page target).
    pub(crate) fn recover_off12(
        &self,
        image: &Image,
        code: &Code,
        adrps: &HashMap<u64, u64>,
    ) -> Vec<Reference> {
        let functions = self.functions[image.identifier.as_str()].as_slice();
        let mut context = FlowContext::new(code, functions, image);
        let mut result = Vec::new();
        let mut sources: Vec<u64> = adrps.keys().copied().collect();
        sources.sort_unstable();
        for source in sources {
            let register = instruction::rd(code.word(source).unwrap_or(0));
            context.via_return.clear();
            context.adrp_function = context
                .function(source)
                .map_or(0, |function| function.start);
            let mut returns = Returns::new();
            let mut visited = Visited::new();
            let usages = self.track(
                &mut context,
                source + 4,
                register,
                adrps[&source],
                &mut returns,
                &mut visited,
            );
            let function = functions.iter().find(|function| function.contains(source));
            for (consumer, target) in usages {
                if function.is_some_and(|function| !function.contains(consumer))
                    && !context.via_return.contains(&consumer)
                {
                    continue;
                }
                result.push(Reference {
                    kind: 6,
                    source: consumer,
                    target,
                    extra: source,
                });
            }
        }
        result
    }

    fn track(
        &self,
        context: &mut FlowContext,
        address: u64,
        register: u32,
        target: u64,
        returns: &mut Returns,
        visited: &mut Visited,
    ) -> Usages {
        let code = context.code;
        let mut result = Usages::new();
        // I keep the reader position apart from the address: the reference's failed jump-table
        // recognizer rewinds its reader, and the output depends on it.
        let mut reader = address;
        for index in 0..10000u64 {
            let word = match code.word(reader) {
                Some(word) => word,
                None => break,
            };
            reader += 4;
            let pc = address + index * 4;
            if !visited.entry(pc).or_default().insert(register) {
                break;
            }
            if let Some(offset) = instruction::decode_page_offset(word) {
                if instruction::rn(word) == register {
                    result.insert(pc, target.wrapping_add(u64::from(offset)));
                }
            } else if instruction::ret(word) {
                if let Some(function) = context.function(pc)
                    && function.start == context.adrp_function
                {
                    let sites = context
                        .return_sites
                        .get(&function.start)
                        .cloned()
                        .unwrap_or_default();
                    for site in sites {
                        let usages = self.track(context, site, register, target, returns, visited);
                        for (source, target) in usages {
                            result.insert(source, target);
                            context.via_return.insert(source);
                        }
                    }
                }
                break;
            } else if instruction::brk(word) {
                break;
            } else if instruction::is_bl(word)
                || instruction::blr(word)
                || instruction::auth_call(word)
            {
                if register < 8 {
                    break;
                }
                match (instruction::is_bl(word), instruction::branch(word, pc)) {
                    (true, Some(callee)) => {
                        let (written, known) = self.callee_writes(code, callee, register);
                        if written || (!known && register <= 18) {
                            break;
                        }
                        let mut return_visited = HashSet::new();
                        if !self.may_return(context, callee, returns, &mut return_visited) {
                            break;
                        }
                        continue;
                    }
                    _ => {
                        if (19..=28).contains(&register) {
                            continue;
                        }
                        break;
                    }
                }
            } else if instruction::br(word) {
                if self.follow_jump_table(
                    context,
                    word,
                    &mut reader,
                    register,
                    target,
                    &mut result,
                    returns,
                    visited,
                ) {
                    break;
                }
            } else if instruction::auth_jump(word) {
                break;
            } else if !instruction::linear(word) {
                if let Some(branch) = instruction::branch(word, pc)
                    && code.word(branch).is_some()
                {
                    let usages = self.track(context, branch, register, target, returns, visited);
                    merge(&mut result, usages);
                }
                if instruction::b(word) {
                    break;
                }
                continue;
            } else if word & 0x7fe0_ffe0 == 0x2a00_03e0 && instruction::rm(word) == register {
                let usages = self.track(
                    context,
                    pc + 4,
                    instruction::rd(word),
                    target,
                    returns,
                    visited,
                );
                merge(&mut result, usages);
            }
            if instruction::writes(word, register) {
                break;
            }
        }
        result
    }

    /// Whether the leaf at `start` writes `register`, and whether the answer is known.
    fn callee_writes(&self, code: &Code, start: u64, register: u32) -> (bool, bool) {
        let mut pc = start;
        for _ in 0..64 {
            let word = match code.word(pc) {
                Some(word) => word,
                None => return (false, false),
            };
            if instruction::ret(word) {
                return (false, true);
            }
            if !instruction::linear(word)
                || instruction::auth_jump(word)
                || instruction::auth_call(word)
            {
                return (false, false);
            }
            let stack = word & 0x0a00_0000 == 0x0800_0000 && instruction::rn(word) == 31;
            if stack
                && (instruction::store(word) || instruction::store_pair(word))
                && (instruction::rd(word) == register
                    || (instruction::store_pair(word) && (word >> 10) & 31 == register))
            {
                return (false, false);
            }
            if !stack && instruction::writes(word, register) {
                return (true, true);
            }
            pc += 4;
        }
        (false, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn follow_jump_table(
        &self,
        context: &mut FlowContext,
        branch: u32,
        reader: &mut u64,
        register: u32,
        target: u64,
        result: &mut Usages,
        returns: &mut Returns,
        visited: &mut Visited,
    ) -> bool {
        let code = context.code;
        // These move the reader whether or not the pattern matches, as the reference's do.
        fn back(code: &Code, reader: &mut u64, count: u64) -> bool {
            if *reader >= code.section.address + count * 4 {
                *reader -= count * 4;
                true
            } else {
                false
            }
        }
        fn read(code: &Code, reader: &mut u64) -> Option<u32> {
            let word = code.word(*reader);
            if word.is_some() {
                *reader += 4;
            }
            word
        }
        // Each step moves back, then reads, and stops at the first failure like the reference.
        fn step(code: &Code, reader: &mut u64, count: u64) -> Option<u32> {
            if back(code, reader, count) {
                read(code, reader)
            } else {
                None
            }
        }
        let branch_register = instruction::rn(branch);
        let add = match step(code, reader, 2) {
            Some(add) if instruction::add(add) && branch_register == instruction::rd(add) => add,
            _ => return false,
        };
        let offset_register = instruction::rm(add);
        if !back(code, reader, 2) {
            return false;
        }
        let adr_address = *reader;
        let load = match step(code, reader, 1) {
            Some(load)
                if load & 0xffe0_fc00 == 0xb8a0_7800
                    && offset_register == instruction::rd(load) =>
            {
                load
            }
            _ => return false,
        };
        let base_register = instruction::rn(load);
        let index_register = instruction::rm(load);
        let table_add = match step(code, reader, 2) {
            Some(word) if instruction::add(word) && base_register == instruction::rd(word) => word,
            _ => return false,
        };
        let table_offset = u64::from(instruction::decode_page_offset(table_add).unwrap_or(0));
        let adrp = match step(code, reader, 2) {
            Some(word)
                if instruction::is_adrp(word)
                    && instruction::rn(table_add) == instruction::rd(word) =>
            {
                word
            }
            _ => return false,
        };
        // The pinned reference passes the reader's post-instruction address.
        let table = instruction::adrp(adrp, *reader).wrapping_add(table_offset);
        let compare = match step(code, reader, 3) {
            Some(word)
                if word & 0x7f80_001f == 0x7100_001f && index_register == instruction::rn(word) =>
            {
                word
            }
            _ => return false,
        };
        let count =
            u64::from((compare >> 10) & 0xfff) << if (compare >> 22) & 1 == 1 { 12 } else { 0 };
        if code.word(table).is_none() {
            return true;
        }
        *reader = table;
        for _ in 0..count {
            let raw = match read(code, reader) {
                Some(raw) => raw,
                None => break,
            };
            let destination = adr_address.wrapping_add(i64::from(raw as i32) as u64);
            if code.word(destination).is_none() {
                continue;
            }
            let usages = self.track(context, destination, register, target, returns, visited);
            merge(result, usages);
        }
        true
    }

    fn may_return(
        &self,
        context: &FlowContext,
        start: u64,
        returns: &mut Returns,
        visited: &mut HashSet<u64>,
    ) -> bool {
        if let Some(known) = returns.get(&start) {
            return *known;
        }
        if context.panic_addresses.contains(&start) {
            returns.insert(start, false);
            return false;
        }
        let code = context.code;
        if code.word(start).is_none() {
            let result = self.foreign_may_return(start, 0);
            returns.insert(start, result);
            return result;
        }
        let mut pc = start;
        for _ in 0..1000 {
            let word = match code.word(pc) {
                Some(word) => word,
                None => break,
            };
            if !visited.insert(pc) {
                return false;
            }
            if instruction::ret(word) || instruction::brk(word) || instruction::auth_jump(word) {
                returns.insert(start, true);
                return true;
            } else if instruction::is_bl(word) || instruction::blr(word) {
                match (instruction::is_bl(word), instruction::branch(word, pc)) {
                    (true, Some(callee)) => {
                        if !self.may_return(context, callee, returns, visited) {
                            returns.insert(start, false);
                            return false;
                        }
                    }
                    _ => return true,
                }
            } else if !instruction::linear(word) {
                match instruction::branch(word, pc) {
                    Some(target) => {
                        if self.may_return(context, target, returns, visited) {
                            returns.insert(start, true);
                            return true;
                        }
                        if instruction::b(word) {
                            returns.insert(start, false);
                            return false;
                        }
                    }
                    None => return true,
                }
            }
            pc += 4;
        }
        true
    }

    fn foreign_may_return(&self, start: u64, depth: u32) -> bool {
        if let Some(known) = self.foreign_returns.borrow().get(&start) {
            return *known;
        }
        let index = crate::bytes::upper_bound(&self.all_function_starts, start).checked_sub(1);
        let function = match index {
            Some(index) if self.all_functions[index].start == start && depth <= 8 => {
                self.all_functions[index]
            }
            _ => return true,
        };
        // Recursion assumes the function returns until proven otherwise.
        self.foreign_returns.borrow_mut().insert(start, true);
        let mut result = false;
        let mut seen = HashSet::new();
        let mut work = vec![start];
        while !work.is_empty() && !result {
            let mut pc = work.pop().unwrap_or(start);
            while !result {
                if !function.contains(pc) || !seen.insert(pc) {
                    break;
                }
                let word = match self.word_anywhere(pc) {
                    Some(word) => word,
                    None => {
                        result = true;
                        break;
                    }
                };
                if instruction::ret(word) {
                    result = true;
                } else if instruction::brk(word) {
                    break;
                } else if instruction::br(word) || instruction::auth_jump(word) {
                    result = true;
                } else if instruction::is_bl(word) {
                    if let Some(target) = instruction::branch(word, pc)
                        && !self.foreign_may_return(target, depth + 1)
                    {
                        break;
                    }
                    pc += 4;
                    continue;
                } else if instruction::b(word) {
                    let target = instruction::branch(word, pc).unwrap_or(pc);
                    if !function.contains(target) {
                        result = self.foreign_may_return(target, depth + 1);
                        break;
                    }
                    pc = target;
                    continue;
                } else {
                    if let Some(target) = instruction::branch(word, pc) {
                        work.push(target);
                    }
                    pc += 4;
                    continue;
                }
                break;
            }
        }
        self.foreign_returns.borrow_mut().insert(start, result);
        result
    }
}
