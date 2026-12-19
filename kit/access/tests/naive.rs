// SPDX-License-Identifier: MIT
//! The evaluation against a naive one (RFC 0016, 14): random schemas – unions, intersections, stratified exclusions,
//! subject sets, follows, wildcards, recursion – and random tuples with validity and history, from a generator of its
//! own (seeded, reproducible). The naive evaluator materialises every relation and permission of the small universe as
//! sets, stratum by stratum, to the fixpoint (stratified Datalog); every `check`, `list_objects` and `list_subjects`
//! must agree with it, sans-IO too, and every proof `explain` gives must verify – and stop verifying when altered.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use kernoid_access::{
    Access, Allowed, At, Expr, Keys, Member, Memory, Object, PageRequest, Position, Schema, Stored, Subject, Timestamp,
    Tuple, TypeName,
    sansio::{Answer, Question},
    verify,
};
use kernoid_base::Sha256Hash;
use kernoid_crypt::{Domain, pq::HybridVerifyingKey};

/// xorshift64*: small, seeded, the same everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

const TYPES: [&str; 3] = ["t0", "t1", "t2"];
const RELATIONS: [&str; 3] = ["r0", "r1", "r2"];
const PERMISSIONS: [&str; 3] = ["p0", "p1", "p2"];
const IDS: [&str; 3] = ["a", "b", "c"];

fn random_expr(rng: &mut Rng, depth: u32) -> String {
    let names: Vec<&str> = RELATIONS.iter().chain(PERMISSIONS.iter()).copied().collect();
    let term = |rng: &mut Rng| -> String {
        if rng.chance(35) {
            format!("{}->{}", RELATIONS[rng.below(3)], names[rng.below(names.len())])
        } else {
            names[rng.below(names.len())].to_owned()
        }
    };
    if depth == 0 || rng.chance(40) {
        return term(rng);
    }
    let operand = |rng: &mut Rng| {
        let e = random_expr(rng, depth - 1);
        if e.contains(' ') { format!("({e})") } else { e }
    };
    match rng.below(3) {
        0 => format!("{} | {}", operand(rng), operand(rng)),
        1 => format!("{} & {}", operand(rng), operand(rng)),
        _ => format!("{} - {}", operand(rng), operand(rng)),
    }
}

/// A random schema that parses: every type has the same names, so that every follow is valid; exclusions that are
/// not stratified are refused by the parser, and the generator tries again.
fn random_schema(rng: &mut Rng) -> Schema {
    loop {
        let mut text = String::new();
        for ty in TYPES {
            text.push_str(&format!("type {ty} {{\n"));
            for relation in RELATIONS {
                let mut allowed = BTreeSet::new();
                for _ in 0..1 + rng.below(3) {
                    let t = TYPES[rng.below(3)];
                    allowed.insert(match rng.below(4) {
                        0 => format!("{t}:*"),
                        1 => format!("{t}#{}", [RELATIONS, PERMISSIONS].concat()[rng.below(6)]),
                        _ => t.to_owned(),
                    });
                }
                let allowed: Vec<String> = allowed.into_iter().collect();
                text.push_str(&format!("  relation {relation}: {}\n", allowed.join(" | ")));
            }
            for permission in PERMISSIONS {
                text.push_str(&format!("  permission {permission} = {}\n", random_expr(rng, 2)));
            }
            text.push_str("}\n");
        }
        if let Ok(schema) = Schema::parse(&text) {
            return schema;
        }
    }
}

fn t(ms: i64) -> Timestamp {
    Timestamp::from_millis(ms).unwrap()
}

fn objects() -> Vec<Object> {
    TYPES.iter().flat_map(|ty| IDS.iter().map(move |id| Object::new(ty, id).unwrap())).collect()
}

fn subjects() -> Vec<Subject> {
    let mut out = Vec::new();
    for o in objects() {
        out.push(Subject::Object(o.clone()));
        for name in RELATIONS.iter().chain(PERMISSIONS.iter()) {
            out.push(Subject::Set(o.clone(), name.parse().unwrap()));
        }
    }
    for ty in TYPES {
        out.push(Subject::Everyone(ty.parse().unwrap()));
    }
    out
}

/// Random tuples the schema allows, with validity around 1000 ms and some taken away at a revision.
fn random_tuples(rng: &mut Rng, schema: &Schema, count: usize) -> Memory {
    let mut memory = Memory::new();
    for revision in 1..=count as u64 {
        let object = objects()[rng.below(9)].clone();
        let relation = RELATIONS[rng.below(3)];
        let Some(r) = schema.relation(object.ty.as_str(), relation) else { continue };
        let subject = match &r.allowed[rng.below(r.allowed.len())] {
            Allowed::Object(ty) => Subject::Object(Object::new(ty.as_str(), IDS[rng.below(3)]).unwrap()),
            Allowed::Everyone(ty) => Subject::Everyone(ty.clone()),
            Allowed::Set(ty, name) => Subject::Set(Object::new(ty.as_str(), IDS[rng.below(3)]).unwrap(), name.clone()),
        };
        let from = rng.chance(20).then(|| t(500 + rng.below(1000) as i64));
        let until = rng.chance(20).then(|| t(800 + rng.below(1000) as i64));
        let tuple = Tuple::new(object, relation.parse().unwrap(), subject).valid(from, until);
        let mut stored = Stored::system(tuple);
        stored.added = Some(Position::Revision(revision));
        if rng.chance(15) {
            stored.removed = Some(Position::Revision(revision + 1 + rng.below(count) as u64));
        }
        memory.insert(stored);
    }
    memory
}

type Node = (TypeName, kernoid_access::Name);

/// The stratum of every relation and permission: above every node it excludes.
fn strata(schema: &Schema) -> BTreeMap<Node, u32> {
    fn deps(schema: &Schema, ty: &TypeName, e: &Expr, negative: bool, out: &mut Vec<(Node, bool)>) {
        match e {
            Expr::Name(n) => out.push(((ty.clone(), n.clone()), negative)),
            Expr::Follow(a, b) => {
                out.push(((ty.clone(), a.clone()), negative));
                for allowed in &schema.relation(ty.as_str(), a.as_str()).unwrap().allowed {
                    out.push(((allowed.ty().clone(), b.clone()), negative));
                }
            }
            Expr::Union(list) | Expr::Intersection(list) => {
                list.iter().for_each(|e| deps(schema, ty, e, negative, out))
            }
            Expr::Exclusion(l, r) => {
                deps(schema, ty, l, negative, out);
                deps(schema, ty, r, true, out);
            }
        }
    }
    let mut edges: BTreeMap<Node, Vec<(Node, bool)>> = BTreeMap::new();
    for (ty, def) in schema.types() {
        for (name, member) in &def.members {
            let mut out = Vec::new();
            match member {
                Member::Relation(r) => {
                    for allowed in &r.allowed {
                        if let Allowed::Set(t, n) = allowed {
                            out.push(((t.clone(), n.clone()), false));
                        }
                    }
                }
                Member::Permission(e) => deps(schema, ty, e, false, &mut out),
            }
            edges.insert((ty.clone(), name.clone()), out);
        }
    }
    let mut stratum: BTreeMap<Node, u32> = edges.keys().map(|k| (k.clone(), 0)).collect();
    loop {
        let mut changed = false;
        for (node, out) in &edges {
            for (dep, negative) in out {
                let need = stratum[dep] + u32::from(*negative);
                if stratum[node] < need {
                    stratum.insert(node.clone(), need);
                    changed = true;
                }
            }
        }
        if !changed {
            return stratum;
        }
    }
}

/// Every (object, name, subject) that holds, computed naively.
fn naive(schema: &Schema, memory: &Memory, at: &At) -> HashSet<(Object, String, Subject)> {
    let tuples: Vec<&Stored> = memory.all().iter().filter(|s| s.visible(at) && schema.fits(&s.tuple).is_ok()).collect();
    let strata = strata(schema);
    let top = strata.values().copied().max().unwrap_or(0);
    let mut held: HashSet<(Object, String, Subject)> = HashSet::new();
    let subjects = subjects();
    fn expr(e: &Expr, o: &Object, s: &Subject, tuples: &[&Stored], held: &HashSet<(Object, String, Subject)>) -> bool {
        match e {
            Expr::Name(n) => held.contains(&(o.clone(), n.to_string(), s.clone())),
            Expr::Follow(a, b) => tuples.iter().any(|st| {
                st.tuple.object == *o
                    && st.tuple.relation == *a
                    && matches!(&st.tuple.subject, Subject::Object(q) if held.contains(&(q.clone(), b.to_string(), s.clone())))
            }),
            Expr::Union(list) => list.iter().any(|e| expr(e, o, s, tuples, held)),
            Expr::Intersection(list) => list.iter().all(|e| expr(e, o, s, tuples, held)),
            Expr::Exclusion(l, r) => expr(l, o, s, tuples, held) && !expr(r, o, s, tuples, held),
        }
    }
    for level in 0..=top {
        loop {
            let mut added = Vec::new();
            for o in objects() {
                for (name, member) in &schema.types()[&o.ty].members {
                    if strata[&(o.ty.clone(), name.clone())] != level {
                        continue;
                    }
                    for s in &subjects {
                        let key = (o.clone(), name.to_string(), s.clone());
                        if held.contains(&key) {
                            continue;
                        }
                        let holds = match member {
                            Member::Relation(_) => tuples.iter().any(|st| {
                                st.tuple.object == o
                                    && st.tuple.relation == *name
                                    && match &st.tuple.subject {
                                        x if x == s => true,
                                        Subject::Everyone(ty) => matches!(s, Subject::Object(so) if so.ty == *ty),
                                        Subject::Set(q, r) => held.contains(&(q.clone(), r.to_string(), s.clone())),
                                        _ => false,
                                    }
                            }),
                            Member::Permission(e) => expr(e, &o, s, &tuples, &held),
                        };
                        if holds {
                            added.push(key);
                        }
                    }
                }
            }
            if added.is_empty() {
                break;
            }
            held.extend(added);
        }
    }
    held
}

struct NoKeys;

impl Keys for NoKeys {
    fn domain(&self) -> Domain {
        Domain::KERNOID
    }

    fn key(&self, _: &Sha256Hash) -> Option<HybridVerifyingKey> {
        None
    }
}

fn names() -> Vec<&'static str> {
    RELATIONS.iter().chain(PERMISSIONS.iter()).copied().collect()
}

#[test]
fn the_evaluation_agrees_with_the_naive_one() {
    let (mut checks, mut yes, mut proofs, mut exclusions) = (0, 0, 0, 0);
    for seed in 1..=120u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let schema = random_schema(&mut rng);
        let count = 10 + rng.below(30);
        let memory = random_tuples(&mut rng, &schema, count);
        let at = if rng.chance(50) {
            At::time(t(rng.below(2000) as i64))
        } else {
            At::as_of(t(rng.below(2000) as i64), Position::Revision(rng.below(45) as u64))
        };
        let access = Access::new(&schema);
        let truth = naive(&schema, &memory, &at);
        for o in objects() {
            for name in names() {
                for s in subjects() {
                    let expected = truth.contains(&(o.clone(), name.to_owned(), s.clone()));
                    let got = access.check(&memory, &s, name, &o, &at).unwrap();
                    assert_eq!(got, expected, "seed {seed}: {s} {name} {o}\n{schema}");
                    checks += 1;
                    if !expected {
                        continue;
                    }
                    yes += 1;
                    let proof = access.explain(&memory, &s, name, &o, &at).unwrap().expect("a proof");
                    let verdict = verify(&schema, &proof, &NoKeys).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
                    verdict.confirm(&access, &memory).unwrap();
                    exclusions += verdict.exclusions.len();
                    proofs += 1;
                    // Altered: another subject that does not have it.
                    if let Some(other) =
                        subjects().into_iter().find(|x| !truth.contains(&(o.clone(), name.to_owned(), x.clone())))
                    {
                        let mut forged = proof.clone();
                        forged.subject = other;
                        let refused = match verify(&schema, &forged, &NoKeys) {
                            Err(_) => true,
                            Ok(verdict) => verdict.confirm(&access, &memory).is_err(),
                        };
                        assert!(refused, "seed {seed}: a forged proof verified");
                    }
                }
            }
        }
        // The lists, against the sets.
        for s in subjects() {
            for ty in TYPES {
                for name in names() {
                    let expected: Vec<Object> = objects()
                        .into_iter()
                        .filter(|o| o.ty == ty && truth.contains(&(o.clone(), name.to_owned(), s.clone())))
                        .collect();
                    let mut got = Vec::new();
                    let mut page = PageRequest::first(2);
                    loop {
                        let found = access.list_objects(&memory, &s, name, ty, &at, &page).unwrap();
                        got.extend(found.items);
                        match found.next {
                            Some(next) => page.after = Some(next),
                            None => break,
                        }
                    }
                    assert_eq!(got, expected, "seed {seed}: objects {s} {name} {ty}\n{schema}");
                }
            }
        }
        for o in objects() {
            for name in names() {
                let found = access.list_subjects(&memory, &o, name, &at, &PageRequest::first(1000)).unwrap();
                let has = |s: &Subject| truth.contains(&(o.clone(), name.to_owned(), s.clone()));
                // Everything listed has it; never a subject set.
                for s in &found.items {
                    assert!(has(s) && !matches!(s, Subject::Set(..)), "seed {seed}: {s} listed for {o} {name}");
                }
                // Everyone of a type that has it is listed, and every object that has it is – or everyone of its type.
                for s in subjects() {
                    let listed = found.items.contains(&s);
                    match &s {
                        Subject::Everyone(_) if has(&s) => assert!(listed, "seed {seed}: {s} not listed, {o} {name}"),
                        Subject::Object(x) if has(&s) => assert!(
                            listed || found.items.contains(&Subject::Everyone(x.ty.clone())),
                            "seed {seed}: {s} not listed for {o} {name}\n{schema}"
                        ),
                        _ => {}
                    }
                }
                let mut sorted = found.items.clone();
                sorted.sort();
                assert_eq!(sorted, found.items);
            }
        }
        // Sans-IO answers as the synchronous functions do.
        let o = objects()[rng.below(9)].clone();
        let s = subjects()[rng.below(subjects().len())].clone();
        let question = Question::Check { subject: s.clone(), permission: "p0".into(), object: o.clone() };
        let answer = access.start(question, at.clone()).run(&memory).unwrap();
        assert_eq!(answer, Answer::Check(truth.contains(&(o, "p0".into(), s))));
    }
    // The generator made what it should: enough answers of both kinds, proofs, exclusions to ask again.
    eprintln!("checks {checks}, yes {yes}, exclusions {exclusions}");
    assert!(checks > 100_000 && yes > 2_000 && proofs == yes && exclusions > 100, "{checks} {yes} {exclusions}");
}
