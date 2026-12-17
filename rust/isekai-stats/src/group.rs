//! Groups: a struct whose fields are the values, as in `iroh-metrics`.
//!
//! **`macro_rules!`, not a derive** (plan §4.1, D1): what the macro has to do is
//! read each field's name, type and doc comment into the list, which a
//! declarative macro does without a proc-macro crate to publish beside this one.

use crate::metric::{Kind, Series};

/// What one value is, without its count: the list the explainer is checked
/// against (plan §7) and a report is validated by (§5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricInfo {
    /// The group's name, as in a report.
    pub group: &'static str,
    /// The value's name within the group.
    pub name: &'static str,
    /// Its doc comment, as one line.
    pub help: String,
    /// Which kind it is.
    pub kind: Kind,
}

impl MetricInfo {
    /// The name in OpenMetrics: `{group}_{name}`, as `iroh-metrics` writes it.
    pub fn full_name(&self) -> String {
        format!("{}_{}", self.group, self.name)
    }
}

/// One value and everything counted for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSnapshot {
    /// What it is.
    pub info: MetricInfo,
    /// Every combination of labels, zeros included.
    pub series: Vec<Series>,
}

/// Joins a doc comment's lines into one, as `--help` would want it.
#[doc(hidden)]
pub fn help(lines: &[&str]) -> String {
    lines
        .iter()
        .map(|line| line.trim())
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Defines a group: the struct, its list, and the one instance the process
/// counts into.
macro_rules! group {
    (
        $(#[doc = $gdoc:literal])*
        pub struct $Name:ident as $gname:literal in $instance:ident {
            $(
                $(#[doc = $doc:literal])*
                pub $field:ident: $ty:ty,
            )+
        }
    ) => {
        $(#[doc = $gdoc])*
        #[derive(Debug)]
        pub struct $Name {
            $(
                $(#[doc = $doc])*
                pub $field: $ty,
            )+
        }

        impl $Name {
            /// The group's name, as in a report.
            pub const NAME: &'static str = $gname;

            fn new() -> Self {
                Self {
                    $($field: <$ty as $crate::metric::Metric>::new(),)+
                }
            }

            /// What each value is, in the order they are declared.
            pub fn describe() -> Vec<$crate::group::MetricInfo> {
                vec![$(
                    $crate::group::MetricInfo {
                        group: $gname,
                        name: stringify!($field),
                        help: $crate::group::help(&[$($doc),*]),
                        kind: <$ty as $crate::metric::Metric>::KIND,
                    },
                )+]
            }

            /// Everything counted so far.
            pub fn snapshot(&self) -> Vec<$crate::group::MetricSnapshot> {
                Self::describe()
                    .into_iter()
                    .zip([$($crate::metric::Metric::series(&self.$field)),+])
                    .map(|(info, series)| $crate::group::MetricSnapshot { info, series })
                    .collect()
            }
        }

        /// The process's one instance of the group, which everything counts into.
        pub fn $instance() -> &'static $Name {
            static INSTANCE: std::sync::LazyLock<$Name> = std::sync::LazyLock::new($Name::new);
            &INSTANCE
        }
    };
}

pub(crate) use group;
