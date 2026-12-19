// SPDX-License-Identifier: MIT
//! What a schema must satisfy (KPR 0016, 3.2), and the assertions its graph proves (11).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{
    Allowed, Assertion, Claim, Expr, Member, Pos, Relation, SchemaError, TypeDef,
    parse::{PClaim, PExpr, PMember, PType},
};
use crate::model::{Name, TypeName};

/// A relation or permission of a type: a node of the schema's graph.
type Node = (TypeName, Name);

/// Builds the types from the parsed tree, checking everything but the graph's properties, then those.
pub(super) fn check(parsed: Vec<PType>) -> Result<BTreeMap<TypeName, TypeDef>, SchemaError> {
    // Names first, so that every reference can be resolved.
    let mut kinds: BTreeMap<TypeName, BTreeMap<Name, (bool, Pos)>> = BTreeMap::new();
    for ty in &parsed {
        if kinds.contains_key(&ty.name) {
            return Err(SchemaError::new(ty.pos, format!("the type {} is defined twice", ty.name)));
        }
        let mut names = BTreeMap::new();
        let mut assertions = BTreeSet::new();
        for member in &ty.members {
            let (name, pos, is_relation) = match member {
                PMember::Relation { name, pos, .. } => (name, *pos, true),
                PMember::Permission { name, pos, .. } => (name, *pos, false),
                PMember::Assert { name, pos, .. } => {
                    if !assertions.insert(name.clone()) {
                        return Err(SchemaError::new(*pos, format!("the assertion {name} is defined twice")));
                    }
                    continue;
                }
            };
            if names.insert(name.clone(), (is_relation, pos)).is_some() {
                return Err(SchemaError::new(pos, format!("{name} is defined twice in {}", ty.name)));
            }
        }
        kinds.insert(ty.name.clone(), names);
    }
    let mut resolver = Resolver { kinds: &kinds, relations: BTreeMap::new() };
    // The allowed subjects of every relation, which follows need.
    for ty in &parsed {
        for member in &ty.members {
            if let PMember::Relation { name, allowed, .. } = member {
                for (a, pos) in allowed {
                    resolver.allowed(a, *pos)?;
                }
                let list: Vec<Allowed> = allowed.iter().map(|(a, _)| a.clone()).collect();
                let mut unique = list.clone();
                unique.sort();
                unique.dedup();
                if unique.len() != list.len() {
                    return Err(SchemaError::new(allowed[0].1, format!("{name} allows a subject twice")));
                }
                resolver.relations.insert((ty.name.clone(), name.clone()), list);
            }
        }
    }

    let mut types = BTreeMap::new();
    for ty in &parsed {
        let mut members = BTreeMap::new();
        let mut assertions = BTreeMap::new();
        for member in &ty.members {
            match member {
                PMember::Relation { name, granted_by, valid_at_most, valid_from_now, .. } => {
                    let granted_by = granted_by.as_ref().map(|e| resolver.expr(&ty.name, e)).transpose()?;
                    let allowed = resolver.relations[&(ty.name.clone(), name.clone())].clone();
                    members.insert(
                        name.clone(),
                        Member::Relation(Relation {
                            allowed,
                            granted_by,
                            valid_at_most: *valid_at_most,
                            valid_from_now: *valid_from_now,
                        }),
                    );
                }
                PMember::Permission { name, expr, .. } => {
                    members.insert(name.clone(), Member::Permission(resolver.expr(&ty.name, expr)?));
                }
                PMember::Assert { name, claim, .. } => {
                    let claim = match claim {
                        PClaim::Never(allowed, apos, permission, ppos) => {
                            resolver.allowed(allowed, *apos)?;
                            if !resolver.defines(&ty.name, permission) {
                                return Err(SchemaError::new(*ppos, format!("{} has no {permission}", ty.name)));
                            }
                            Claim::Never(allowed.clone(), permission.clone())
                        }
                        PClaim::Within(l, r) => Claim::Within(resolver.expr(&ty.name, l)?, resolver.expr(&ty.name, r)?),
                        PClaim::Apart(l, r) => Claim::Apart(resolver.expr(&ty.name, l)?, resolver.expr(&ty.name, r)?),
                    };
                    assertions.insert(name.clone(), Assertion { name: name.clone(), claim, proven: false });
                }
            }
        }
        types.insert(ty.name.clone(), TypeDef { members, assertions });
    }

    stratified(&parsed, &resolver)?;
    granted_by_guards(&parsed, &types)?;
    prove(&mut types);
    Ok(types)
}

struct Resolver<'a> {
    kinds: &'a BTreeMap<TypeName, BTreeMap<Name, (bool, Pos)>>,
    relations: BTreeMap<Node, Vec<Allowed>>,
}

impl Resolver<'_> {
    fn defines(&self, ty: &TypeName, name: &Name) -> bool {
        self.kinds.get(ty).is_some_and(|names| names.contains_key(name))
    }

    fn allowed(&self, allowed: &Allowed, pos: Pos) -> Result<(), SchemaError> {
        let ty = allowed.ty();
        if !self.kinds.contains_key(ty) {
            return Err(SchemaError::new(pos, format!("no type {ty}")));
        }
        if let Allowed::Set(ty, relation) = allowed
            && !self.defines(ty, relation)
        {
            return Err(SchemaError::new(pos, format!("{ty} has no {relation}")));
        }
        Ok(())
    }

    fn expr(&self, ty: &TypeName, e: &PExpr) -> Result<Expr, SchemaError> {
        Ok(match e {
            PExpr::Name(name, pos) => {
                if !self.defines(ty, name) {
                    return Err(SchemaError::new(*pos, format!("{ty} has no {name}")));
                }
                Expr::Name(name.clone())
            }
            PExpr::Follow(relation, name, pos) => {
                match self.kinds.get(ty).and_then(|names| names.get(relation)) {
                    None => return Err(SchemaError::new(*pos, format!("{ty} has no {relation}"))),
                    Some((false, _)) => {
                        return Err(SchemaError::new(
                            *pos,
                            format!("{relation} is a permission: only relations can be followed"),
                        ));
                    }
                    Some((true, _)) => {}
                }
                for allowed in &self.relations[&(ty.clone(), relation.clone())] {
                    if !self.defines(allowed.ty(), name) {
                        return Err(SchemaError::new(
                            *pos,
                            format!("{relation} allows {allowed}, and {} has no {name}", allowed.ty()),
                        ));
                    }
                }
                Expr::Follow(relation.clone(), name.clone())
            }
            PExpr::Union(list) => Expr::Union(list.iter().map(|e| self.expr(ty, e)).collect::<Result<_, _>>()?),
            PExpr::Intersection(list) => {
                Expr::Intersection(list.iter().map(|e| self.expr(ty, e)).collect::<Result<_, _>>()?)
            }
            PExpr::Exclusion(l, r, _) => Expr::Exclusion(Box::new(self.expr(ty, l)?), Box::new(self.expr(ty, r)?)),
        })
    }
}

/// An edge of the dependency graph: positive, or through the right side of an exclusion (then with its place).
#[derive(Clone, Copy)]
struct Edge {
    to: usize,
    negative: Option<Pos>,
}

/// The nodes a parsed expression depends on directly, with their sign.
fn edges(
    ty: &TypeName,
    e: &PExpr,
    negative: Option<Pos>,
    relations: &BTreeMap<Node, Vec<Allowed>>,
    out: &mut Vec<(Node, Option<Pos>)>,
) {
    match e {
        PExpr::Name(name, _) => out.push(((ty.clone(), name.clone()), negative)),
        PExpr::Follow(relation, name, _) => {
            out.push(((ty.clone(), relation.clone()), negative));
            for allowed in &relations[&(ty.clone(), relation.clone())] {
                out.push(((allowed.ty().clone(), name.clone()), negative));
            }
        }
        PExpr::Union(list) | PExpr::Intersection(list) => {
            list.iter().for_each(|e| edges(ty, e, negative, relations, out));
        }
        PExpr::Exclusion(l, r, pos) => {
            edges(ty, l, negative, relations, out);
            edges(ty, r, negative.or(Some(*pos)), relations, out);
        }
    }
}

/// Refuses a schema in which a relation or permission depends on itself through the right side of an exclusion.
fn stratified(parsed: &[PType], resolver: &Resolver<'_>) -> Result<(), SchemaError> {
    let mut index: HashMap<Node, usize> = HashMap::new();
    for ty in parsed {
        for member in &ty.members {
            if let PMember::Relation { name, .. } | PMember::Permission { name, .. } = member {
                let next = index.len();
                index.insert((ty.name.clone(), name.clone()), next);
            }
        }
    }
    let mut graph: Vec<Vec<Edge>> = vec![Vec::new(); index.len()];
    for ty in parsed {
        for member in &ty.members {
            let mut out = Vec::new();
            let from = match member {
                PMember::Relation { name, allowed, .. } => {
                    for (allowed, _) in allowed {
                        if let Allowed::Set(t, r) = allowed {
                            out.push(((t.clone(), r.clone()), None));
                        }
                    }
                    (ty.name.clone(), name.clone())
                }
                PMember::Permission { name, expr, .. } => {
                    edges(&ty.name, expr, None, &resolver.relations, &mut out);
                    (ty.name.clone(), name.clone())
                }
                PMember::Assert { .. } => continue,
            };
            let from = index[&from];
            graph[from].extend(out.into_iter().map(|(node, negative)| Edge { to: index[&node], negative }));
        }
    }
    let component = components(&graph);
    for (from, edges) in graph.iter().enumerate() {
        for edge in edges {
            if let Some(pos) = edge.negative
                && component[from] == component[edge.to]
            {
                return Err(SchemaError::new(
                    pos,
                    "exclusion is not stratified: what is excluded depends on what excludes it",
                ));
            }
        }
    }
    Ok(())
}

/// The strongly connected components of a graph (Tarjan's algorithm, without recursion): a component's number per node.
fn components(graph: &[Vec<Edge>]) -> Vec<usize> {
    let n = graph.len();
    let (mut index, mut low, mut on_stack) = (vec![usize::MAX; n], vec![0; n], vec![false; n]);
    let (mut component, mut stack, mut next, mut count) = (vec![usize::MAX; n], Vec::new(), 0, 0);
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work = vec![(root, 0usize)];
        while let Some(&mut (node, ref mut child)) = work.last_mut() {
            if *child == 0 && index[node] == usize::MAX {
                index[node] = next;
                low[node] = next;
                next += 1;
                stack.push(node);
                on_stack[node] = true;
            }
            if let Some(edge) = graph[node].get(*child) {
                *child += 1;
                let to = edge.to;
                if index[to] == usize::MAX {
                    work.push((to, 0));
                } else if on_stack[to] {
                    low[node] = low[node].min(index[to]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[node]);
            }
            if low[node] == index[node] {
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component[member] = count;
                    if member == node {
                        break;
                    }
                }
                count += 1;
            }
        }
    }
    component
}

/// Every node a node depends on, through any edge.
fn depends(types: &BTreeMap<TypeName, TypeDef>, start: Vec<Node>) -> BTreeSet<Node> {
    let mut seen: BTreeSet<Node> = BTreeSet::new();
    let mut work = start;
    while let Some(node) = work.pop() {
        if !seen.insert(node.clone()) {
            continue;
        }
        let Some(member) = types.get(&node.0).and_then(|t| t.members.get(&node.1)) else { continue };
        match member {
            Member::Relation(r) => {
                for allowed in &r.allowed {
                    if let Allowed::Set(t, n) = allowed {
                        work.push((t.clone(), n.clone()));
                    }
                }
            }
            Member::Permission(e) => direct(types, &node.0, e, &mut work),
        }
    }
    seen
}

fn direct(types: &BTreeMap<TypeName, TypeDef>, ty: &TypeName, e: &Expr, out: &mut Vec<Node>) {
    match e {
        Expr::Name(name) => out.push((ty.clone(), name.clone())),
        Expr::Follow(relation, name) => {
            out.push((ty.clone(), relation.clone()));
            if let Some(Member::Relation(r)) = types.get(ty).and_then(|t| t.members.get(relation)) {
                for allowed in &r.allowed {
                    out.push((allowed.ty().clone(), name.clone()));
                }
            }
        }
        Expr::Union(list) | Expr::Intersection(list) => list.iter().for_each(|e| direct(types, ty, e, out)),
        Expr::Exclusion(l, r) => {
            direct(types, ty, l, out);
            direct(types, ty, r, out);
        }
    }
}

/// Refuses a `granted by` whose exclusion depends on the relation it guards: giving the right would change who may
/// give it.
fn granted_by_guards(parsed: &[PType], types: &BTreeMap<TypeName, TypeDef>) -> Result<(), SchemaError> {
    fn rights(e: &PExpr, out: &mut Vec<(PExpr, Pos)>) {
        match e {
            PExpr::Name(..) | PExpr::Follow(..) => {}
            PExpr::Union(list) | PExpr::Intersection(list) => list.iter().for_each(|e| rights(e, out)),
            PExpr::Exclusion(l, r, pos) => {
                rights(l, out);
                out.push(((**r).clone(), *pos));
                rights(r, out);
            }
        }
    }
    for ty in parsed {
        for member in &ty.members {
            let PMember::Relation { name, granted_by: Some(guard), .. } = member else { continue };
            let mut excluded = Vec::new();
            rights(guard, &mut excluded);
            for (right, pos) in excluded {
                let mut start = Vec::new();
                direct(types, &ty.name, &strip(&right), &mut start);
                if depends(types, start).contains(&(ty.name.clone(), name.clone())) {
                    return Err(SchemaError::new(
                        pos,
                        format!("\"granted by\" of {name} excludes something that depends on {name}"),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// A parsed expression without positions (all its names were resolved before).
fn strip(e: &PExpr) -> Expr {
    match e {
        PExpr::Name(name, _) => Expr::Name(name.clone()),
        PExpr::Follow(relation, name, _) => Expr::Follow(relation.clone(), name.clone()),
        PExpr::Union(list) => Expr::Union(list.iter().map(strip).collect()),
        PExpr::Intersection(list) => Expr::Intersection(list.iter().map(strip).collect()),
        PExpr::Exclusion(l, r, _) => Expr::Exclusion(Box::new(strip(l)), Box::new(strip(r))),
    }
}

/// Which relations and permissions a subject of a form can reach, from the schema alone: tuples may name it where a
/// relation allows it, subject sets carry it on, unions need one part, intersections all, exclusions their left side,
/// follows the other type's name. An over-approximation – what is not reached is never had.
pub(crate) fn reach(types: &BTreeMap<TypeName, TypeDef>, form: &Allowed) -> BTreeSet<Node> {
    let mut reached: BTreeSet<Node> = BTreeSet::new();
    loop {
        let before = reached.len();
        for (ty, def) in types {
            for (name, member) in &def.members {
                let node = (ty.clone(), name.clone());
                if reached.contains(&node) {
                    continue;
                }
                let hit = match member {
                    Member::Relation(r) => r.allowed.iter().any(|allowed| match (allowed, form) {
                        (Allowed::Object(t), Allowed::Object(f)) => t == f,
                        (Allowed::Everyone(t), Allowed::Object(f) | Allowed::Everyone(f)) => t == f,
                        (Allowed::Set(t, n), Allowed::Set(f, m)) if t == f && n == m => true,
                        (Allowed::Set(t, n), _) => reached.contains(&(t.clone(), n.clone())),
                        _ => false,
                    }),
                    Member::Permission(e) => reaches(types, ty, e, &reached),
                };
                if hit {
                    reached.insert(node);
                }
            }
        }
        if reached.len() == before {
            return reached;
        }
    }
}

fn reaches(types: &BTreeMap<TypeName, TypeDef>, ty: &TypeName, e: &Expr, reached: &BTreeSet<Node>) -> bool {
    match e {
        Expr::Name(name) => reached.contains(&(ty.clone(), name.clone())),
        Expr::Follow(relation, name) => match types.get(ty).and_then(|t| t.members.get(relation)) {
            Some(Member::Relation(r)) => r
                .allowed
                .iter()
                .any(|a| matches!(a, Allowed::Object(t) if reached.contains(&(t.clone(), name.clone())))),
            _ => false,
        },
        Expr::Union(list) => list.iter().any(|e| reaches(types, ty, e, reached)),
        Expr::Intersection(list) => list.iter().all(|e| reaches(types, ty, e, reached)),
        Expr::Exclusion(l, _) => reaches(types, ty, l, reached),
    }
}

/// Marks the `never` assertions the graph proves.
fn prove(types: &mut BTreeMap<TypeName, TypeDef>) {
    let mut proven = Vec::new();
    for (ty, def) in types.iter() {
        for (name, assertion) in &def.assertions {
            if let Claim::Never(form, permission) = &assertion.claim
                && !reach(types, form).contains(&(ty.clone(), permission.clone()))
            {
                proven.push((ty.clone(), name.clone()));
            }
        }
    }
    for (ty, name) in proven {
        if let Some(a) = types.get_mut(&ty).and_then(|t| t.assertions.get_mut(&name)) {
            a.proven = true;
        }
    }
}
