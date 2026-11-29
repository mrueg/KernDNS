//! The optimizer passes of expr-lang that change what a program does
//! (`optimizer/in_array.go`, `optimizer/fold.go`): constant folding turns
//! `x and false` into `false` without evaluating `x`, makes `1 % 0` a
//! compile error, and literal arrays constants; `x in ['a', 'b']` becomes
//! a set lookup, which fails on non-string `x`. The other passes only
//! make programs faster.

use super::eval::{Expr, go_pow};
use super::value::Value;

pub(super) fn optimize(e: Expr) -> Result<Expr, String> {
    let mut e = walk(e, &mut |e| Ok(in_array(e)))?;
    for _ in 0..1000 {
        let mut applied = false;
        e = walk(e, &mut |e| fold(e, &mut applied))?;
        if !applied {
            break;
        }
    }
    Ok(e)
}

fn bx(e: Expr, f: &mut impl FnMut(Expr) -> Result<Expr, String>) -> Result<Box<Expr>, String> {
    Ok(Box::new(walk(e, f)?))
}

fn opt(e: Option<Box<Expr>>, f: &mut impl FnMut(Expr) -> Result<Expr, String>) -> Result<Option<Box<Expr>>, String> {
    e.map(|e| bx(*e, f)).transpose()
}

fn all(es: Vec<Expr>, f: &mut impl FnMut(Expr) -> Result<Expr, String>) -> Result<Vec<Expr>, String> {
    es.into_iter().map(|e| walk(e, f)).collect()
}

/// Rebuild `e` bottom-up, applying `f` to every node after its children.
fn walk(e: Expr, f: &mut impl FnMut(Expr) -> Result<Expr, String>) -> Result<Expr, String> {
    super::parse::grow(|| walk_node(e, f))
}

fn walk_node(e: Expr, f: &mut impl FnMut(Expr) -> Result<Expr, String>) -> Result<Expr, String> {
    let e = match e {
        Expr::Array(es) => Expr::Array(all(es, f)?),
        Expr::Map(pairs) => Expr::Map(
            pairs
                .into_iter()
                .map(|(k, v)| Ok((walk(k, f)?, walk(v, f)?)))
                .collect::<Result<_, String>>()?,
        ),
        Expr::Env(g, args) => Expr::Env(g, all(args, f)?),
        Expr::CallValue(c, args) => Expr::CallValue(bx(*c, f)?, all(args, f)?),
        Expr::Method {
            recv,
            name,
            args,
            optional,
        } => Expr::Method {
            recv: bx(*recv, f)?,
            name,
            args: all(args, f)?,
            optional,
        },
        Expr::Builtin(n, args) => Expr::Builtin(n, all(args, f)?),
        Expr::Pred {
            kind,
            coll,
            body,
            extra,
        } => Expr::Pred {
            kind,
            coll: bx(*coll, f)?,
            body: opt(body, f)?,
            extra: opt(extra, f)?,
        },
        Expr::Not(x) => Expr::Not(bx(*x, f)?),
        Expr::Neg(x) => Expr::Neg(bx(*x, f)?),
        Expr::Bin(op, l, r) => Expr::Bin(op, bx(*l, f)?, bx(*r, f)?),
        Expr::And(l, r) => Expr::And(bx(*l, f)?, bx(*r, f)?),
        Expr::Or(l, r) => Expr::Or(bx(*l, f)?, bx(*r, f)?),
        Expr::Coalesce(l, r) => Expr::Coalesce(bx(*l, f)?, bx(*r, f)?),
        Expr::InSet(x, s) => Expr::InSet(bx(*x, f)?, s),
        Expr::MatchRe(x, re) => Expr::MatchRe(bx(*x, f)?, re),
        Expr::Cond(c, a, b) => Expr::Cond(bx(*c, f)?, bx(*a, f)?, bx(*b, f)?),
        Expr::Chain(x) => Expr::Chain(bx(*x, f)?),
        Expr::Fetch { base, prop, optional } => Expr::Fetch {
            base: bx(*base, f)?,
            prop: bx(*prop, f)?,
            optional,
        },
        Expr::Slice { base, from, to } => Expr::Slice {
            base: bx(*base, f)?,
            from: opt(from, f)?,
            to: opt(to, f)?,
        },
        Expr::Let(slot, v, b) => Expr::Let(slot, bx(*v, f)?, bx(*b, f)?),
        Expr::Seq(es) => Expr::Seq(all(es, f)?),
        e @ (Expr::Lit(_) | Expr::Var(_) | Expr::Local(_) | Expr::Pointer | Expr::PointerIndex | Expr::PointerAcc) => e,
    };
    f(e)
}

fn in_array(e: Expr) -> Expr {
    match e {
        Expr::Bin("in", l, r) => match *r {
            Expr::Array(items) if !items.is_empty() && items.iter().all(|i| matches!(i, Expr::Lit(Value::Str(_)))) => {
                let mut set: Vec<String> = items
                    .into_iter()
                    .map(|i| match i {
                        Expr::Lit(Value::Str(s)) => s,
                        _ => unreachable!(),
                    })
                    .collect();
                set.sort();
                set.dedup();
                Expr::InSet(l, set)
            }
            r => Expr::Bin("in", l, Box::new(r)),
        },
        e => e,
    }
}

fn num(e: &Expr) -> Option<Value> {
    match e {
        Expr::Lit(v @ (Value::Int(_) | Value::Float(_))) => Some(v.clone()),
        _ => None,
    }
}

fn lit_bool(e: &Expr) -> Option<bool> {
    match e {
        Expr::Lit(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn f64_of(v: &Value) -> f64 {
    match v {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        _ => 0.0,
    }
}

fn fold(e: Expr, applied: &mut bool) -> Result<Expr, String> {
    let mut done = |v: Value| {
        *applied = true;
        Ok(Expr::Lit(v))
    };
    match e {
        Expr::Neg(x) => match *x {
            Expr::Lit(Value::Int(i)) => done(Value::Int(i.wrapping_neg())),
            Expr::Lit(Value::Float(f)) => done(Value::Float(-f)),
            x => Ok(Expr::Neg(Box::new(x))),
        },
        Expr::Not(x) => match lit_bool(&x) {
            Some(b) => done(Value::Bool(!b)),
            None => Ok(Expr::Not(x)),
        },
        Expr::Bin(op, l, r) => {
            if let (Some(a), Some(b)) = (num(&l), num(&r)) {
                let both_int = matches!((&a, &b), (Value::Int(_), Value::Int(_)));
                let (x, y) = (f64_of(&a), f64_of(&b));
                let (i, j) = match (&a, &b) {
                    (Value::Int(i), Value::Int(j)) => (*i, *j),
                    _ => (0, 0),
                };
                match op {
                    "+" => {
                        return done(if both_int {
                            Value::Int(i.wrapping_add(j))
                        } else {
                            Value::Float(x + y)
                        });
                    }
                    "-" => {
                        return done(if both_int {
                            Value::Int(i.wrapping_sub(j))
                        } else {
                            Value::Float(x - y)
                        });
                    }
                    "*" => {
                        return done(if both_int {
                            Value::Int(i.wrapping_mul(j))
                        } else {
                            Value::Float(x * y)
                        });
                    }
                    "/" => return done(Value::Float(x / y)),
                    "**" => return done(Value::Float(go_pow(x, y))),
                    "%" if both_int => {
                        if j == 0 {
                            return Err("integer divide by zero".into());
                        }
                        return done(Value::Int(i.wrapping_rem(j)));
                    }
                    "==" if both_int => return done(Value::Bool(i == j)),
                    _ => {}
                }
            }
            match (op, &*l, &*r) {
                ("+", Expr::Lit(Value::Str(a)), Expr::Lit(Value::Str(b))) => {
                    return done(Value::Str(format!("{a}{b}")));
                }
                ("==", Expr::Lit(Value::Str(a)), Expr::Lit(Value::Str(b))) => return done(Value::Bool(a == b)),
                ("==", Expr::Lit(Value::Bool(a)), Expr::Lit(Value::Bool(b))) => return done(Value::Bool(a == b)),
                _ => {}
            }
            Ok(Expr::Bin(op, l, r))
        }
        Expr::And(l, r) => {
            let (a, b) = (lit_bool(&l), lit_bool(&r));
            if a == Some(true) {
                *applied = true;
                Ok(*r)
            } else if b == Some(true) {
                *applied = true;
                Ok(*l)
            } else if a == Some(false) || b == Some(false) {
                done(Value::Bool(false))
            } else {
                Ok(Expr::And(l, r))
            }
        }
        Expr::Or(l, r) => {
            let (a, b) = (lit_bool(&l), lit_bool(&r));
            if a == Some(false) {
                *applied = true;
                Ok(*r)
            } else if b == Some(false) {
                *applied = true;
                Ok(*l)
            } else if a == Some(true) || b == Some(true) {
                done(Value::Bool(true))
            } else {
                Ok(Expr::Or(l, r))
            }
        }
        Expr::Array(items)
            if !items.is_empty()
                && items.iter().all(|i| {
                    matches!(
                        i,
                        Expr::Lit(Value::Int(_) | Value::Float(_) | Value::Str(_) | Value::Bool(_))
                    )
                }) =>
        {
            done(Value::List(
                items
                    .into_iter()
                    .map(|i| match i {
                        Expr::Lit(v) => v,
                        _ => unreachable!(),
                    })
                    .collect(),
            ))
        }
        e => Ok(e),
    }
}
