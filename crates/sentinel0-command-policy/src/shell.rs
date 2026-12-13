use brush_parser::{
    ParserOptions,
    ast::{
        AndOr, AndOrList, Command, CommandPrefixOrSuffixItem, CompoundCommand, CompoundList,
        ExtendedTestExpr, IoFileRedirectTarget, IoRedirect, Pipeline, ProcessSubstitutionKind,
        Program, RedirectList, SimpleCommand, Word,
    },
    parse_tokens, tokenize_str, unquote_str,
    word::{self, Parameter, ParameterExpr, WordPiece, WordPieceWithSource},
};

const MAX_NESTING: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnparseableCommand(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssignmentKind {
    None,
    Only,
    WithCommand,
}

impl AssignmentKind {
    const fn any(self) -> bool {
        !matches!(self, Self::None)
    }

    #[cfg(test)]
    const fn only(self) -> bool {
        matches!(self, Self::Only)
    }
}

#[derive(Debug)]
pub struct CommandInfo {
    pub rendered: String,
    pub program: String,
    pub arguments: Vec<String>,
    pub filter_position: bool,
    assignment_kind: AssignmentKind,
    pub has_unsafe_redirection: bool,
}

#[derive(Debug, Default)]
pub struct Analysis {
    commands: Vec<CommandInfo>,
    pub substitution: Option<&'static str>,
    pub file_redirection: Option<String>,
    seen_top_level_command: bool,
}

impl CommandInfo {
    #[must_use = "the result identifies assignment-bearing commands"]
    pub const fn has_assignment(&self) -> bool {
        self.assignment_kind.any()
    }
}

impl Analysis {
    #[must_use = "the returned commands describe the parsed shell source"]
    pub fn commands(&self) -> &[CommandInfo] {
        &self.commands
    }

    pub fn invocations(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.commands
            .iter()
            .filter(|command| !command.program.is_empty())
            .map(|command| (command.program.as_str(), command.arguments.as_slice()))
    }
}

fn parse_program(source: &str) -> Result<Program, UnparseableCommand> {
    let tokens = tokenize_str(source)
        .map_err(|error| UnparseableCommand(format!("shell tokenization failed: {error}")))?;
    parse_tokens(&tokens, &ParserOptions::default())
        .map_err(|error| UnparseableCommand(format!("shell parsing failed: {error}")))
}

fn check_nesting(depth: usize) -> Result<(), UnparseableCommand> {
    if depth > MAX_NESTING {
        return Err(UnparseableCommand("substitutions nested too deeply".into()));
    }
    Ok(())
}

fn scan_nested_source(
    source: &str,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    check_nesting(depth)?;
    let program = parse_program(source)?;
    walk_program(&program, analysis, depth)
}

fn scan_parameter(
    parameter: &Parameter,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    if let Parameter::NamedWithIndex { index, .. } = parameter {
        scan_word_text(index, analysis, depth)?;
    }
    Ok(())
}

fn scan_optional_text(
    value: Option<&str>,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    if let Some(value) = value {
        scan_word_text(value, analysis, depth)?;
    }
    Ok(())
}

fn scan_parameter_expr(
    expression: &ParameterExpr,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    match expression {
        ParameterExpr::Parameter { parameter, .. }
        | ParameterExpr::ParameterLength { parameter, .. }
        | ParameterExpr::Transform { parameter, .. } => scan_parameter(parameter, analysis, depth),
        ParameterExpr::UseDefaultValues {
            parameter,
            default_value,
            ..
        } => {
            scan_parameter(parameter, analysis, depth)?;
            scan_optional_text(default_value.as_deref(), analysis, depth)
        }
        ParameterExpr::AssignDefaultValues { .. } => Err(UnparseableCommand(
            "assignment-style parameter expansion is not supported by exec policy".into(),
        )),
        ParameterExpr::IndicateErrorIfNullOrUnset {
            parameter,
            error_message,
            ..
        } => {
            scan_parameter(parameter, analysis, depth)?;
            scan_optional_text(error_message.as_deref(), analysis, depth)
        }
        ParameterExpr::UseAlternativeValue {
            parameter,
            alternative_value,
            ..
        } => {
            scan_parameter(parameter, analysis, depth)?;
            scan_optional_text(alternative_value.as_deref(), analysis, depth)
        }
        ParameterExpr::RemoveSmallestSuffixPattern {
            parameter, pattern, ..
        }
        | ParameterExpr::RemoveLargestSuffixPattern {
            parameter, pattern, ..
        }
        | ParameterExpr::RemoveSmallestPrefixPattern {
            parameter, pattern, ..
        }
        | ParameterExpr::RemoveLargestPrefixPattern {
            parameter, pattern, ..
        }
        | ParameterExpr::UppercaseFirstChar {
            parameter, pattern, ..
        }
        | ParameterExpr::UppercasePattern {
            parameter, pattern, ..
        }
        | ParameterExpr::LowercaseFirstChar {
            parameter, pattern, ..
        }
        | ParameterExpr::LowercasePattern {
            parameter, pattern, ..
        } => {
            scan_parameter(parameter, analysis, depth)?;
            scan_optional_text(pattern.as_deref(), analysis, depth)
        }
        ParameterExpr::Substring {
            parameter,
            offset,
            length,
            ..
        } => {
            scan_parameter(parameter, analysis, depth)?;
            scan_word_text(&offset.value, analysis, depth)?;
            if let Some(length) = length {
                scan_word_text(&length.value, analysis, depth)?;
            }
            Ok(())
        }
        ParameterExpr::ReplaceSubstring {
            parameter,
            pattern,
            replacement,
            ..
        } => {
            scan_parameter(parameter, analysis, depth)?;
            scan_word_text(pattern, analysis, depth)?;
            scan_optional_text(replacement.as_deref(), analysis, depth)
        }
        ParameterExpr::VariableNames { .. } | ParameterExpr::MemberKeys { .. } => Ok(()),
    }
}

fn scan_word_pieces(
    pieces: &[WordPieceWithSource],
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    for piece in pieces {
        match &piece.piece {
            WordPiece::CommandSubstitution(source) => {
                analysis.substitution.get_or_insert("$(");
                scan_nested_source(source, analysis, depth + 1)?;
            }
            WordPiece::BackquotedCommandSubstitution(source) => {
                analysis.substitution.get_or_insert("`");
                scan_nested_source(source, analysis, depth + 1)?;
            }
            WordPiece::DoubleQuotedSequence(nested)
            | WordPiece::GettextDoubleQuotedSequence(nested) => {
                scan_word_pieces(nested, analysis, depth)?;
            }
            WordPiece::ParameterExpansion(expression) => {
                scan_parameter_expr(expression, analysis, depth)?;
            }
            WordPiece::ArithmeticExpression(_) => {
                return Err(UnparseableCommand(
                    "arithmetic expansion can mutate shell state and is not supported by exec policy"
                        .into(),
                ));
            }
            WordPiece::Text(_)
            | WordPiece::SingleQuotedText(_)
            | WordPiece::AnsiCQuotedText(_)
            | WordPiece::TildeExpansion(_)
            | WordPiece::EscapeSequence(_) => {}
        }
    }
    Ok(())
}

fn scan_word_text(
    text: &str,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    let pieces = word::parse(text, &ParserOptions::default())
        .map_err(|error| UnparseableCommand(format!("shell word parsing failed: {error}")))?;
    scan_word_pieces(&pieces, analysis, depth)
}

fn scan_word(
    value: &Word,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    scan_word_text(&value.value, analysis, depth)
}

fn scan_extended_test(
    expression: &ExtendedTestExpr,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    match expression {
        ExtendedTestExpr::And(left, right) | ExtendedTestExpr::Or(left, right) => {
            scan_extended_test(left, analysis, depth)?;
            scan_extended_test(right, analysis, depth)
        }
        ExtendedTestExpr::Not(inner) | ExtendedTestExpr::Parenthesized(inner) => {
            scan_extended_test(inner, analysis, depth)
        }
        ExtendedTestExpr::UnaryTest(_, word) => scan_word(word, analysis, depth),
        ExtendedTestExpr::BinaryTest(_, left, right) => {
            scan_word(left, analysis, depth)?;
            scan_word(right, analysis, depth)
        }
    }
}

const fn process_substitution_marker(kind: &ProcessSubstitutionKind) -> &'static str {
    match kind {
        ProcessSubstitutionKind::Read => "<(",
        ProcessSubstitutionKind::Write => ">(",
    }
}

fn scan_redirect(
    redirect: &IoRedirect,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<bool, UnparseableCommand> {
    match redirect {
        IoRedirect::File(_, _, target) => match target {
            IoFileRedirectTarget::Filename(word) => {
                scan_word(word, analysis, depth)?;
                let target = unquote_str(&word.value);
                if target != "/dev/null" {
                    analysis
                        .file_redirection
                        .get_or_insert_with(|| redirect.to_string());
                    return Ok(true);
                }
                Ok(false)
            }
            IoFileRedirectTarget::Fd(_) => Ok(false),
            IoFileRedirectTarget::Duplicate(word) => {
                scan_word(word, analysis, depth)?;
                let target = unquote_str(&word.value);
                if target == "-" || target.chars().all(|ch| ch.is_ascii_digit()) {
                    Ok(false)
                } else {
                    analysis
                        .file_redirection
                        .get_or_insert_with(|| redirect.to_string());
                    Ok(true)
                }
            }
            IoFileRedirectTarget::ProcessSubstitution(kind, command) => {
                analysis
                    .substitution
                    .get_or_insert_with(|| process_substitution_marker(kind));
                walk_compound_list(&command.list, analysis, depth + 1)?;
                Ok(false)
            }
        },
        IoRedirect::HereDocument(_, here_document) => {
            if here_document.requires_expansion {
                let pieces =
                    word::parse_heredoc(&here_document.doc.value, &ParserOptions::default())
                        .map_err(|error| {
                            UnparseableCommand(format!("here-document parsing failed: {error}"))
                        })?;
                scan_word_pieces(&pieces, analysis, depth)?;
            }
            Ok(false)
        }
        IoRedirect::HereString(_, word) => {
            scan_word(word, analysis, depth)?;
            Ok(false)
        }
        IoRedirect::OutputAndError(word, _) => {
            scan_word(word, analysis, depth)?;
            let target = unquote_str(&word.value);
            if target != "/dev/null" {
                analysis
                    .file_redirection
                    .get_or_insert_with(|| redirect.to_string());
                return Ok(true);
            }
            Ok(false)
        }
    }
}

fn scan_redirects(
    redirects: Option<&RedirectList>,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<bool, UnparseableCommand> {
    let Some(redirects) = redirects else {
        return Ok(false);
    };
    let mut unsafe_redirection = false;
    for redirect in &redirects.0 {
        unsafe_redirection |= scan_redirect(redirect, analysis, depth)?;
    }
    Ok(unsafe_redirection)
}

fn scan_item(
    item: &CommandPrefixOrSuffixItem,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<bool, UnparseableCommand> {
    match item {
        CommandPrefixOrSuffixItem::IoRedirect(redirect) => scan_redirect(redirect, analysis, depth),
        CommandPrefixOrSuffixItem::Word(word)
        | CommandPrefixOrSuffixItem::AssignmentWord(_, word) => {
            scan_word(word, analysis, depth)?;
            Ok(false)
        }
        CommandPrefixOrSuffixItem::ProcessSubstitution(kind, command) => {
            analysis
                .substitution
                .get_or_insert_with(|| process_substitution_marker(kind));
            walk_compound_list(&command.list, analysis, depth + 1)?;
            Ok(false)
        }
    }
}

fn command_arguments(simple: &SimpleCommand) -> Vec<String> {
    simple
        .suffix
        .as_ref()
        .into_iter()
        .flat_map(|suffix| suffix.0.iter())
        .filter_map(|item| match item {
            CommandPrefixOrSuffixItem::Word(word)
            | CommandPrefixOrSuffixItem::AssignmentWord(_, word) => Some(unquote_str(&word.value)),
            _ => None,
        })
        .collect()
}

fn assignment_kind(simple: &SimpleCommand) -> AssignmentKind {
    // The parser also recognizes assignment-shaped arguments in the suffix.
    // Only assignments before the command name change the shell environment.
    // Declaration builtins that interpret suffixes as assignments are rejected
    // separately by the command policy.
    let Some(prefix) = &simple.prefix else {
        return AssignmentKind::None;
    };
    let is_assignment = |item: &CommandPrefixOrSuffixItem| {
        matches!(item, CommandPrefixOrSuffixItem::AssignmentWord(_, _))
    };
    if !prefix.0.iter().any(is_assignment) {
        AssignmentKind::None
    } else if simple.word_or_name.is_none() && prefix.0.iter().all(is_assignment) {
        AssignmentKind::Only
    } else {
        AssignmentKind::WithCommand
    }
}

fn push_before_nested(analysis: &mut Analysis, nested_start: usize, command: CommandInfo) {
    let nested = analysis.commands.split_off(nested_start);
    analysis.commands.push(command);
    analysis.commands.extend(nested);
}

fn walk_simple(
    simple: &SimpleCommand,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    let filter_position = depth > 0 || analysis.seen_top_level_command;
    if depth == 0 {
        analysis.seen_top_level_command = true;
    }
    let nested_start = analysis.commands.len();
    let mut unsafe_redirection = false;
    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            unsafe_redirection |= scan_item(item, analysis, depth)?;
        }
    }
    if let Some(word) = &simple.word_or_name {
        scan_word(word, analysis, depth)?;
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            unsafe_redirection |= scan_item(item, analysis, depth)?;
        }
    }

    let assignment_kind = assignment_kind(simple);
    let Some(program) = simple.word_or_name.as_ref() else {
        push_before_nested(
            analysis,
            nested_start,
            CommandInfo {
                rendered: simple.to_string(),
                program: String::new(),
                arguments: Vec::new(),
                filter_position,
                assignment_kind,
                has_unsafe_redirection: unsafe_redirection,
            },
        );
        return Ok(());
    };
    push_before_nested(
        analysis,
        nested_start,
        CommandInfo {
            rendered: simple.to_string(),
            program: unquote_str(&program.value),
            arguments: command_arguments(simple),
            filter_position,
            assignment_kind,
            has_unsafe_redirection: unsafe_redirection,
        },
    );
    Ok(())
}

fn walk_command(
    command: &Command,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    match command {
        Command::Simple(simple) => walk_simple(simple, analysis, depth),
        Command::Compound(compound, redirects) => {
            walk_compound(compound, redirects.as_ref(), analysis, depth)
        }
        Command::Function(_) => Err(UnparseableCommand(
            "function definitions are not supported by exec policy".into(),
        )),
    }
}

fn walk_pipeline(
    pipeline: &Pipeline,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    for command in &pipeline.seq {
        walk_command(command, analysis, depth)?;
    }
    Ok(())
}

fn walk_and_or(
    list: &AndOrList,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    walk_pipeline(&list.first, analysis, depth)?;
    for additional in &list.additional {
        match additional {
            AndOr::And(pipeline) | AndOr::Or(pipeline) => {
                walk_pipeline(pipeline, analysis, depth)?;
            }
        }
    }
    Ok(())
}

fn walk_compound_list(
    list: &CompoundList,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    check_nesting(depth)?;
    for item in &list.0 {
        walk_and_or(&item.0, analysis, depth)?;
    }
    Ok(())
}

fn walk_compound(
    command: &CompoundCommand,
    redirects: Option<&RedirectList>,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    // Extended tests must scan their expression and redirects together so
    // both nested commands and unsafe redirects remain attributed to the test.
    if !matches!(command, CompoundCommand::ExtendedTest(_)) {
        scan_redirects(redirects, analysis, depth)?;
    }
    match command {
        CompoundCommand::ExtendedTest(test) => {
            let filter_position = depth > 0 || analysis.seen_top_level_command;
            if depth == 0 {
                analysis.seen_top_level_command = true;
            }
            let nested_start = analysis.commands.len();
            scan_extended_test(&test.expr, analysis, depth)?;
            let unsafe_redirection = scan_redirects(redirects, analysis, depth)?;
            push_before_nested(
                analysis,
                nested_start,
                CommandInfo {
                    rendered: format!("[[ {test} ]]"),
                    program: "[[".into(),
                    arguments: Vec::new(),
                    filter_position,
                    assignment_kind: AssignmentKind::None,
                    has_unsafe_redirection: unsafe_redirection,
                },
            );
            Ok(())
        }
        CompoundCommand::Arithmetic(_) => Err(UnparseableCommand(
            "arithmetic commands are not supported by exec policy".into(),
        )),
        CompoundCommand::ArithmeticForClause(_) => Err(UnparseableCommand(
            "arithmetic for clauses are not supported by exec policy".into(),
        )),
        CompoundCommand::BraceGroup(command) => walk_compound_list(&command.list, analysis, depth),
        CompoundCommand::Subshell(command) => walk_compound_list(&command.list, analysis, depth),
        CompoundCommand::ForClause(_) => Err(UnparseableCommand(
            "for/select clauses mutate shell state and are not supported by exec policy".into(),
        )),
        CompoundCommand::CaseClause(_) => Err(UnparseableCommand(
            "case clauses are not supported by exec policy".into(),
        )),
        CompoundCommand::IfClause(command) => {
            walk_compound_list(&command.condition, analysis, depth)?;
            walk_compound_list(&command.then, analysis, depth)?;
            if let Some(elses) = &command.elses {
                for branch in elses {
                    if let Some(condition) = &branch.condition {
                        walk_compound_list(condition, analysis, depth)?;
                    }
                    walk_compound_list(&branch.body, analysis, depth)?;
                }
            }
            Ok(())
        }
        CompoundCommand::WhileClause(command) | CompoundCommand::UntilClause(command) => {
            walk_compound_list(&command.0, analysis, depth)?;
            walk_compound_list(&command.1.list, analysis, depth)
        }
        CompoundCommand::Coprocess(_) => Err(UnparseableCommand(
            "coprocesses are not supported by exec policy".into(),
        )),
    }
}

fn walk_program(
    program: &Program,
    analysis: &mut Analysis,
    depth: usize,
) -> Result<(), UnparseableCommand> {
    for command in &program.complete_commands {
        walk_compound_list(command, analysis, depth)?;
    }
    Ok(())
}

/// Analyze supported literal shell structures without executing them.
///
/// # Errors
/// Returns an error for unsupported or malformed shell syntax.
pub fn analyze(command: &str) -> Result<Analysis, UnparseableCommand> {
    let mut analysis = Analysis::default();
    scan_nested_source(command, &mut analysis, 0)?;
    Ok(analysis)
}

#[must_use = "the returned segments represent top-level command boundaries"]
#[cfg(test)]
fn split_top_level(command: &str) -> Vec<String> {
    analyze(command).map_or_else(
        |_| vec![command.trim().to_owned()],
        |analysis| {
            analysis
                .commands
                .into_iter()
                .filter(|command| !command.assignment_kind.only())
                .map(|command| command.rendered)
                .collect()
        },
    )
}

#[must_use = "the result identifies detected shell substitution syntax"]
#[cfg(test)]
fn has_substitution(command: &str) -> Option<&'static str> {
    analyze(command)
        .ok()
        .and_then(|analysis| analysis.substitution)
}

#[must_use = "the result identifies redirection syntax that requires policy evaluation"]
#[cfg(test)]
fn file_redirection(command: &str) -> Option<String> {
    analyze(command)
        .ok()
        .and_then(|analysis| analysis.file_redirection)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quoted_separators_are_data_not_structure() {
        assert_eq!(
            split_top_level("printf ';|&&' && echo done"),
            vec!["printf ';|&&'", "echo done"]
        );
    }

    #[test]
    fn newlines_and_background_operators_split_commands() {
        assert_eq!(
            split_top_level("uptime & id\npwd&&ls"),
            vec!["uptime", "id", "pwd", "ls"]
        );
        assert_eq!(split_top_level("printf x 2>&1"), vec!["printf x 2>& 1"]);
    }

    #[test]
    fn substitution_detection_covers_process_substitution() {
        assert_eq!(has_substitution("echo '$(id)'"), None);
        assert_eq!(has_substitution("echo \"$(id)\""), Some("$("));
        assert_eq!(has_substitution("echo `id`"), Some("`"));
        assert_eq!(has_substitution("cat <(id)"), Some("<("));
        assert_eq!(has_substitution("echo ${x:-$(id)}"), Some("$("));
    }

    #[test]
    fn strict_redirections_refuse_files_but_not_descriptors_or_dev_null() {
        assert!(file_redirection("printf x > /tmp/x").is_some());
        assert!(file_redirection("cat < /etc/passwd").is_some());
        assert!(file_redirection("printf x 2>&1").is_none());
        assert!(file_redirection("printf x >/dev/null").is_none());
        assert!(file_redirection("cat <<EOF\nx\nEOF").is_none());
    }
}
