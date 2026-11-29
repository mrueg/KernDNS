//! Static types: the part of Go's type system expr-lang's checker sees
//! (`checker/nature`), for the values KernDNS's expressions can produce.

use std::fmt;

/// A Go type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ty {
    /// `interface {}`
    Any,
    /// `*interface {}`: a `template` variable whose type is not known
    /// statically (CoreDNS declares it as `new(any)`).
    PtrAny,
    Bool,
    Int,
    Int64,
    Uint8,
    Float,
    Str,
    /// `time.Duration`
    Duration,
    /// `time.Month`
    Month,
    /// `time.Weekday`
    Weekday,
    /// `time.Time`
    Time,
    /// `*time.Location`
    Location,
    Slice(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
}

/// `reflect.Kind`, as far as the checker looks at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Interface,
    Ptr,
    Bool,
    Int,
    Int64,
    Uint8,
    Float64,
    String,
    Struct,
    Slice,
    Map,
}

impl Ty {
    pub fn kind(&self) -> Kind {
        match self {
            Ty::Any => Kind::Interface,
            Ty::PtrAny | Ty::Location => Kind::Ptr,
            Ty::Bool => Kind::Bool,
            Ty::Int | Ty::Month | Ty::Weekday => Kind::Int,
            Ty::Int64 | Ty::Duration => Kind::Int64,
            Ty::Uint8 => Kind::Uint8,
            Ty::Float => Kind::Float64,
            Ty::Str => Kind::String,
            Ty::Time => Kind::Struct,
            Ty::Slice(_) => Kind::Slice,
            Ty::Map(..) => Kind::Map,
        }
    }

    pub fn any_slice() -> Ty {
        Ty::Slice(Box::new(Ty::Any))
    }

    pub fn str_any_map() -> Ty {
        Ty::Map(Box::new(Ty::Str), Box::new(Ty::Any))
    }

    /// Go's `AssignableTo`, for these types: identical, or to `interface {}`.
    fn assignable(&self, to: &Ty) -> bool {
        self == to || *to == Ty::Any
    }
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ty::Any => f.write_str("interface {}"),
            Ty::PtrAny => f.write_str("*interface {}"),
            Ty::Bool => f.write_str("bool"),
            Ty::Int => f.write_str("int"),
            Ty::Int64 => f.write_str("int64"),
            Ty::Uint8 => f.write_str("uint8"),
            Ty::Float => f.write_str("float64"),
            Ty::Str => f.write_str("string"),
            Ty::Duration => f.write_str("time.Duration"),
            Ty::Month => f.write_str("time.Month"),
            Ty::Weekday => f.write_str("time.Weekday"),
            Ty::Time => f.write_str("time.Time"),
            Ty::Location => f.write_str("*time.Location"),
            Ty::Slice(e) => write!(f, "[]{e}"),
            Ty::Map(k, v) => write!(f, "map[{k}]{v}"),
        }
    }
}

/// The static type of an expression (expr-lang's `Nature`): a Go type,
/// `nil`, or unknown, and for `[]interface {}` arrays the element type
/// when the checker knows it (`[1, 2]` has int elements).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Type {
    pub(super) ty: Option<Ty>,
    pub(super) nil: bool,
    pub(super) elem: Option<Box<Type>>,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.ty {
            Some(t) => t.fmt(f),
            None => f.write_str("unknown"),
        }
    }
}

impl Type {
    pub fn unknown() -> Type {
        Type::default()
    }

    pub fn nil() -> Type {
        Type {
            nil: true,
            ..Type::default()
        }
    }

    pub fn of(t: Ty) -> Type {
        Type {
            ty: Some(t),
            ..Type::default()
        }
    }

    /// `[]interface {}` with element type `elem`.
    pub(super) fn array_of(elem: Type) -> Type {
        Type {
            ty: Some(Ty::any_slice()),
            nil: false,
            elem: Some(Box::new(elem)),
        }
    }

    /// The Go type CoreDNS gives a `template` variable holding this
    /// expression's result: the zero value of a concrete type, `new(any)`
    /// (`*interface {}`) otherwise.
    pub(super) fn for_variable(&self) -> Type {
        match &self.ty {
            Some(t) if t.kind() != Kind::Interface => Type::of(t.clone()),
            _ => Type::of(Ty::PtrAny),
        }
    }

    /// The Go type's name as `reflect.Type.String()` prints it (unknown
    /// and `nil` are `interface {}`, like `Node.Type()`).
    pub fn go_name(&self) -> String {
        match &self.ty {
            Some(t) => t.to_string(),
            None => "interface {}".into(),
        }
    }

    pub(super) fn kind(&self) -> Option<Kind> {
        self.ty.as_ref().map(Ty::kind)
    }

    pub(super) fn is(&self, t: &Ty) -> bool {
        self.ty.as_ref() == Some(t)
    }

    pub(super) fn is_any(&self) -> bool {
        self.is(&Ty::Any)
    }

    pub(super) fn is_unknown(&self) -> bool {
        (self.ty.is_none() && !self.nil) || self.is_any()
    }

    pub(super) fn is_integer(&self) -> bool {
        matches!(self.ty, Some(Ty::Int | Ty::Int64 | Ty::Uint8))
    }

    pub(super) fn is_float(&self) -> bool {
        self.is(&Ty::Float)
    }

    pub(super) fn is_number(&self) -> bool {
        self.is_integer() || self.is_float()
    }

    pub(super) fn is_bool(&self) -> bool {
        self.kind() == Some(Kind::Bool)
    }

    pub(super) fn is_string(&self) -> bool {
        self.kind() == Some(Kind::String)
    }

    pub(super) fn is_time(&self) -> bool {
        self.is(&Ty::Time)
    }

    pub(super) fn is_duration(&self) -> bool {
        self.is(&Ty::Duration)
    }

    pub(super) fn is_bytes(&self) -> bool {
        self.is(&Ty::Slice(Box::new(Ty::Uint8)))
    }

    pub(super) fn is_array(&self) -> bool {
        self.kind() == Some(Kind::Slice)
    }

    pub(super) fn is_map(&self) -> bool {
        self.kind() == Some(Kind::Map)
    }

    pub(super) fn is_struct(&self) -> bool {
        self.kind() == Some(Kind::Struct)
    }

    /// `Deref`: `*interface {}` is `interface {}` (`*time.Location`
    /// would be a struct the checker has no use for, so it stays).
    pub(super) fn deref(&self) -> Type {
        if self.is(&Ty::PtrAny) {
            Type::of(Ty::Any)
        } else {
            self.clone()
        }
    }

    pub(super) fn elem(&self) -> Type {
        match &self.ty {
            Some(Ty::Slice(e)) => match &self.elem {
                Some(r) => (**r).clone(),
                None => Type::of((**e).clone()),
            },
            Some(Ty::Map(_, v)) => Type::of((**v).clone()),
            _ => Type::unknown(),
        }
    }

    pub(super) fn key(&self) -> Type {
        match &self.ty {
            Some(Ty::Map(k, _)) => Type::of((**k).clone()),
            _ => Type::unknown(),
        }
    }

    pub(super) fn assignable_to(&self, to: &Type) -> bool {
        if self.nil && matches!(to.kind(), Some(Kind::Ptr | Kind::Interface | Kind::Map | Kind::Slice)) {
            return true;
        }
        let (Some(a), Some(b)) = (&self.ty, &to.ty) else {
            return false;
        };
        if a.kind() != b.kind() && b.kind() != Kind::Interface {
            return false;
        }
        a.assignable(b)
    }

    pub(super) fn comparable_to(&self, rhs: &Type) -> bool {
        self.is_unknown()
            || rhs.is_unknown()
            || self.nil
            || rhs.nil
            || (self.is_number() && rhs.is_number())
            || (self.is_duration() && rhs.is_duration())
            || (self.is_time() && rhs.is_time())
            || (self.is_array() && rhs.is_array())
            || self.assignable_to(rhs)
    }

    pub(super) fn is_any_of(&self, checks: &[Check]) -> bool {
        checks.iter().any(|c| match c {
            Check::Bool => self.is_bool(),
            Check::Str => self.is_string(),
            Check::Integer => self.is_integer(),
            Check::Number => self.is_number(),
            Check::Map => self.is_map(),
            Check::Array => self.is_array(),
            Check::Time => self.is_time(),
            Check::Duration => self.is_duration(),
        })
    }

    pub(super) fn maybe_compatible(&self, rhs: &Type, checks: &[Check]) -> bool {
        let (a, b) = (self.is_unknown(), rhs.is_unknown());
        (a && b) || (a && rhs.is_any_of(checks)) || (b && self.is_any_of(checks))
    }

    pub(super) fn promote_numeric(&self, rhs: &Type) -> Type {
        if self.is_unknown() || rhs.is_unknown() {
            Type::unknown()
        } else if self.is_float() || rhs.is_float() {
            Type::of(Ty::Float)
        } else {
            Type::of(Ty::Int)
        }
    }

    /// The type as the `reflect.Type` builtins' `Validate` functions get it:
    /// unknown is `interface {}`, `nil` has none.
    pub(super) fn reflect(&self) -> Option<Ty> {
        if self.is_unknown() {
            Some(Ty::Any)
        } else {
            self.ty.clone()
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Check {
    Bool,
    Str,
    Integer,
    Number,
    Map,
    Array,
    Time,
    Duration,
}
