//! The parsed query.

use regex::Regex;
use serde_json::Value;
use time::OffsetDateTime;

/// A whole query: the search stage, its time bounds, then the piped commands.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    /// `None` when the search stage is empty or only sets times: every event.
    pub search: Option<SearchExpr>,
    pub earliest: Option<TimeSpec>,
    pub latest: Option<TimeSpec>,
    pub commands: Vec<Command>,
}

/// The search stage before lowering to a store filter.
#[derive(Debug, Clone, PartialEq)]
pub enum SearchExpr {
    /// A bare word; `*` alone matches everything.
    Word(String),
    /// A double-quoted phrase.
    Phrase(String),
    Field {
        field: String,
        op: SearchOp,
        value: String,
    },
    And(Vec<SearchExpr>),
    Or(Vec<SearchExpr>),
    Not(Box<SearchExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl SearchOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            SearchOp::Eq => "=",
            SearchOp::Ne => "!=",
            SearchOp::Lt => "<",
            SearchOp::Le => "<=",
            SearchOp::Gt => ">",
            SearchOp::Ge => ">=",
        }
    }
}

/// A time bound from `earliest=` or `latest=`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TimeSpec {
    Now,
    /// `-24h`, `+1d`, `-7d@d`: an offset from now, then optionally snapped
    /// down to the start of a unit.
    Relative {
        seconds: i64,
        snap: Option<TimeUnit>,
    },
    Absolute(OffsetDateTime),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeUnit {
    Second,
    Minute,
    Hour,
    Day,
    Week,
}

impl TimeUnit {
    pub fn seconds(&self) -> i64 {
        match self {
            TimeUnit::Second => 1,
            TimeUnit::Minute => 60,
            TimeUnit::Hour => 3600,
            TimeUnit::Day => 86_400,
            TimeUnit::Week => 7 * 86_400,
        }
    }

    pub fn parse(s: &str) -> Option<TimeUnit> {
        Some(match s {
            "s" | "sec" | "secs" | "second" | "seconds" => TimeUnit::Second,
            "m" | "min" | "mins" | "minute" | "minutes" => TimeUnit::Minute,
            "h" | "hr" | "hrs" | "hour" | "hours" => TimeUnit::Hour,
            "d" | "day" | "days" => TimeUnit::Day,
            "w" | "week" | "weeks" => TimeUnit::Week,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Where(Expr),
    Stats {
        aggs: Vec<Agg>,
        by: Vec<String>,
    },
    Timechart {
        /// Bucket width in seconds; `None` picks one from the time range.
        span: Option<i64>,
        aggs: Vec<Agg>,
        by: Option<String>,
        /// Most series kept with `by`; the rest are summed into `OTHER`.
        limit: usize,
    },
    Sort {
        keys: Vec<SortKey>,
        limit: Option<usize>,
    },
    Head(usize),
    Tail(usize),
    Table(Vec<String>),
    Fields {
        remove: bool,
        fields: Vec<String>,
    },
    Rename(Vec<(String, String)>),
    Eval(Vec<(String, Expr)>),
    Dedup(Vec<String>),
    /// `top` and, with `rare`, `rare`.
    Top {
        n: usize,
        fields: Vec<String>,
        rare: bool,
    },
    LookupIoc {
        field: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct SortKey {
    pub field: String,
    pub desc: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Agg {
    pub func: AggFunc,
    pub field: Option<String>,
    /// The output column: the `as` name or the call as written, `dc(src_ip)`.
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFunc {
    Count,
    Dc,
    Sum,
    Avg,
    Min,
    Max,
    Values,
    Earliest,
    Latest,
}

impl AggFunc {
    pub fn parse(s: &str) -> Option<AggFunc> {
        Some(match s {
            "count" | "c" => AggFunc::Count,
            "dc" | "distinct_count" => AggFunc::Dc,
            "sum" => AggFunc::Sum,
            "avg" | "mean" => AggFunc::Avg,
            "min" => AggFunc::Min,
            "max" => AggFunc::Max,
            "values" => AggFunc::Values,
            "earliest" => AggFunc::Earliest,
            "latest" => AggFunc::Latest,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AggFunc::Count => "count",
            AggFunc::Dc => "dc",
            AggFunc::Sum => "sum",
            AggFunc::Avg => "avg",
            AggFunc::Min => "min",
            AggFunc::Max => "max",
            AggFunc::Values => "values",
            AggFunc::Earliest => "earliest",
            AggFunc::Latest => "latest",
        }
    }
}

/// An `eval` or `where` expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Lit(Value),
    Field(String),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Call(Func, Vec<Expr>),
    /// `match(x, "literal")`, with the pattern compiled once at parse time.
    Match(Box<Expr>, Pattern),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Func {
    If,
    Lower,
    Upper,
    Len,
    Substr,
    Coalesce,
    CidrMatch,
    Match,
    IsNull,
    IsNotNull,
    ToNumber,
    ToString,
    Round,
    Abs,
    /// `geoip(ip[, attribute])`: what the geolocation databases say about an address.
    GeoIp,
}

impl Func {
    pub fn parse(s: &str) -> Option<Func> {
        Some(match s {
            "if" => Func::If,
            "lower" => Func::Lower,
            "upper" => Func::Upper,
            "len" => Func::Len,
            "substr" => Func::Substr,
            "coalesce" => Func::Coalesce,
            "cidrmatch" => Func::CidrMatch,
            "match" => Func::Match,
            "isnull" => Func::IsNull,
            "isnotnull" => Func::IsNotNull,
            "tonumber" => Func::ToNumber,
            "tostring" => Func::ToString,
            "round" => Func::Round,
            "abs" => Func::Abs,
            "geoip" => Func::GeoIp,
            _ => return None,
        })
    }

    /// Smallest and largest argument count.
    pub fn arity(&self) -> (usize, usize) {
        match self {
            Func::If => (3, 3),
            Func::Substr => (2, 3),
            Func::Coalesce => (1, usize::MAX),
            Func::CidrMatch | Func::Match => (2, 2),
            Func::Round | Func::GeoIp => (1, 2),
            _ => (1, 1),
        }
    }
}

/// A compiled regex that compares by its source text.
#[derive(Debug, Clone)]
pub struct Pattern(pub Regex);

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}
