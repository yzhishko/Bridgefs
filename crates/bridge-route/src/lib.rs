//! Pure routing logic for Bridgefs: user rules, the automatic policy,
//! path classification/translation and environment filtering. No I/O —
//! every input the decision needs is supplied by the caller, which makes
//! the whole module table-testable (see the unit tests in each submodule).

pub mod decide;
pub mod path;

pub use decide::{
    Action, ArgsSummary, COPY_COMMANDS, CompiledRule, Decision, DecisionSource,
    DecisionWithExplanation, RouteError, RouteInputs, Rule, automatic_policy, compile_rules, decide,
    filter_env, is_copy_command, is_secret_name, parse_size, summarize, validate_rule_globs,
};
pub use path::{
    Side, TranslatedArg, classify, classify_arg, classify_arg_with_exists, classify_path,
    cwd_to_client, expand_tilde, from_client, is_path_like, is_under_mount, join_normalized,
    normalize_path, to_client, translate_arg, translate_args,
};
