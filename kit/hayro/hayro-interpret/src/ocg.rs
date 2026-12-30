use hayro_syntax::object::dict::keys::{
    AS, BASE_STATE, D, OCGS, OCMD, OCPROPERTIES, OFF, ON, P, TYPE, USAGE, VE,
};
use hayro_syntax::budget;
use hayro_syntax::object::{Array, Dict, MaybeRef, Name, Object, ObjectIdentifier};
use std::collections::{HashMap, HashSet};

pub(crate) struct OcgState {
    inactive_ocgs: HashSet<ObjectIdentifier>,
    visibility_stack: Vec<bool>,
}

impl OcgState {
    fn dummy() -> Self {
        Self {
            inactive_ocgs: HashSet::default(),
            visibility_stack: vec![],
        }
    }

    pub(crate) fn from_catalog(catalog: &Dict<'_>) -> Self {
        let Some(oc_properties) = catalog.get::<Dict<'_>>(OCPROPERTIES) else {
            return Self::dummy();
        };

        let Some(config) = oc_properties.get::<Dict<'_>>(D) else {
            return Self::dummy();
        };

        let mut inactive = HashSet::new();

        let base_state = config
            .get::<Name<'_>>(BASE_STATE)
            .and_then(|b| BaseState::from_name(b.as_ref()));

        if base_state.unwrap_or(BaseState::On) == BaseState::Off
            && let Some(ocgs) = oc_properties.get::<Array<'_>>(OCGS)
        {
            for item in ocgs.raw_iter() {
                if let Some(ref_) = item.as_obj_ref() {
                    let id: ObjectIdentifier = ref_.into();
                    inactive.insert(id);
                }
            }
        }

        let mut read_ocg_array = |key, insert_active: bool| {
            if let Some(arr) = config.get::<Array<'_>>(key) {
                for item in arr.raw_iter() {
                    if let Some(ref_) = item.as_obj_ref() {
                        let id: ObjectIdentifier = ref_.into();
                        if insert_active {
                            inactive.remove(&id);
                        } else {
                            inactive.insert(id);
                        }
                    }
                }
            }
        };

        read_ocg_array(ON, true);
        read_ocg_array(OFF, false);
        apply_usage(&config, &mut inactive);

        Self {
            inactive_ocgs: inactive,
            visibility_stack: Vec::new(),
        }
    }

    pub(crate) fn begin_single_oc(&mut self, ocg_id: ObjectIdentifier) {
        let is_active = !self.inactive_ocgs.contains(&ocg_id);
        let visible = self.is_visible() && is_active;
        self.visibility_stack.push(visible);
    }

    pub(crate) fn begin_ocmd(&mut self, ocmd: &Dict<'_>) {
        let policy = ocmd
            .get::<Name<'_>>(P)
            .and_then(|n| OcmdPolicy::from_name(n.as_ref()))
            .unwrap_or(OcmdPolicy::AnyOn);

        let mut ocg_ids: Vec<ObjectIdentifier> = Vec::new();

        if let Some(arr) = ocmd.get::<Array<'_>>(OCGS) {
            for item in arr.raw_iter() {
                if let Some(ref_) = item.as_obj_ref() {
                    ocg_ids.push(ref_.into());
                }
            }
        } else if let Some(ref_) = ocmd.get_ref(OCGS) {
            ocg_ids.push(ref_.into());
        }

        // kernoid: an expression comes before the policy.
        let expression = ocmd.get::<Array<'_>>(VE);
        let expression = expression.and_then(|e| self.evaluate(&e, 0));

        let is_active = if let Some(is_active) = expression {
            is_active
        } else if ocg_ids.is_empty() {
            true
        } else {
            match policy {
                OcmdPolicy::AllOn => ocg_ids.iter().all(|id| !self.inactive_ocgs.contains(id)),
                OcmdPolicy::AnyOn => ocg_ids.iter().any(|id| !self.inactive_ocgs.contains(id)),
                OcmdPolicy::AnyOff => ocg_ids.iter().any(|id| self.inactive_ocgs.contains(id)),
                OcmdPolicy::AllOff => ocg_ids.iter().all(|id| self.inactive_ocgs.contains(id)),
            }
        };

        let visible = self.is_visible() && is_active;
        self.visibility_stack.push(visible);
    }

    /// kernoid: a visibility expression, `[/And …]`, `[/Or …]` or `[/Not …]` of groups and further expressions.
    fn evaluate(&self, expression: &Array<'_>, depth: u32) -> Option<bool> {
        if depth > MAX_EXPRESSION_DEPTH {
            return None;
        }

        let mut items = expression.raw_iter();
        let resolve = |item: MaybeRef<Object<'_>>| -> Option<bool> {
            // A reference is to a group, or to an expression.
            let id = item.as_obj_ref().map(ObjectIdentifier::from);
            match (expression.resolve(item)?, id) {
                (Object::Array(nested), _) => self.evaluate(&nested, depth + 1),
                (_, Some(id)) => Some(!self.inactive_ocgs.contains(&id)),
                _ => None,
            }
        };
        let Object::Name(operator) = expression.resolve(items.next()?)? else {
            return None;
        };
        let mut operands = items.take_while(|_| budget::go_on()).filter_map(resolve);

        match operator.as_ref() {
            b"And" => Some(operands.all(|on| on)),
            b"Or" => Some(operands.any(|on| on)),
            b"Not" => operands.next().map(|on| !on),
            _ => None,
        }
    }

    pub(crate) fn begin_ocg(&mut self, props: &Dict<'_>, ref_id: ObjectIdentifier) {
        match props.get::<Name<'_>>(TYPE).as_deref() {
            Some(OCMD) => self.begin_ocmd(props),
            _ => self.begin_single_oc(ref_id),
        }
    }

    pub(crate) fn begin_marked_content(&mut self) {
        let visible = self.is_visible();
        self.visibility_stack.push(visible);
    }

    pub(crate) fn end_marked_content(&mut self) {
        self.visibility_stack.pop();
    }

    pub(crate) fn is_visible(&self) -> bool {
        self.visibility_stack.last().copied().unwrap_or(true)
    }
}

/// kernoid: how deeply expressions may be nested.
const MAX_EXPRESSION_DEPTH: u32 = 32;

/// kernoid: the groups that the configuration switches by what they are for, when a page is viewed. A group is on only
/// if all its categories in all the dictionaries that name it say so (ISO 32000-1, 8.11.4.4).
fn apply_usage(config: &Dict<'_>, inactive: &mut HashSet<ObjectIdentifier>) {
    let Some(applications) = config.get::<Array<'_>>(AS) else {
        return;
    };
    let mut recommended = HashMap::new();

    for application in applications.filter_iter::<Dict<'_>>() {
        if application.get::<Name<'_>>(b"Event").as_deref() != Some(b"View") {
            continue;
        }
        let (Some(categories), Some(ocgs)) = (
            application.get::<Array<'_>>(b"Category"),
            application.get::<Array<'_>>(OCGS),
        ) else {
            continue;
        };
        let states = categories
            .filter_iter::<Name<'_>>()
            // kernoid: within the budget.
            .take_while(|_| budget::go_on())
            .filter_map(|category| match category.as_ref() {
                b"View" => Some(("View", "ViewState")),
                b"Print" => Some(("Print", "PrintState")),
                b"Export" => Some(("Export", "ExportState")),
                _ => None,
            })
            .collect::<HashSet<_>>();

        for item in ocgs.raw_iter() {
            if !budget::go_on() {
                return;
            }
            let Some(id) = item.as_obj_ref().map(ObjectIdentifier::from) else {
                continue;
            };
            let Some(Object::Dict(group)) = ocgs.resolve(item) else {
                continue;
            };
            let Some(usage) = group.get::<Dict<'_>>(USAGE) else {
                continue;
            };
            for (category, state) in &states {
                let state = usage
                    .get::<Dict<'_>>(category)
                    .and_then(|usage| usage.get::<Name<'_>>(state));
                if let Some(state) = state {
                    *recommended.entry(id).or_insert(true) &= state.as_ref() != b"OFF";
                }
            }
        }
    }

    for (id, on) in recommended {
        if on {
            inactive.remove(&id);
        } else {
            inactive.insert(id);
        }
    }
}

impl Default for OcgState {
    fn default() -> Self {
        Self::dummy()
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
enum BaseState {
    On,
    Off,
    Unchanged,
}

impl BaseState {
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"ON" => Some(Self::On),
            b"OFF" => Some(Self::Off),
            b"Unchanged" => Some(Self::Unchanged),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
enum OcmdPolicy {
    AllOn,
    AnyOn,
    AnyOff,
    AllOff,
}

impl OcmdPolicy {
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"AllOn" => Some(Self::AllOn),
            b"AnyOn" => Some(Self::AnyOn),
            b"AnyOff" => Some(Self::AnyOff),
            b"AllOff" => Some(Self::AllOff),
            _ => None,
        }
    }
}
