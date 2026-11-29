"""Conservative, host-side checks for QNX OS 8.0 boot-policy text.

This is intentionally a source scanner rather than a QNX policy compiler or
buildfile interpreter.  It analyzes visible commands and completed textual
policy statements; it never claims to know the effective target configuration.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import shlex

from .model import (
    Finding,
    InputFile,
    PolicyPathRule,
    ScanResult,
    SourceEvidence,
    StartupPolicyBinding,
    TimelineEvent,
)


DOC_MKQNXIMAGE = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/"
    "topic/manual/mkqnximage_secpol.html"
)
DOC_POLICY = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/"
    "topic/manual/secpol_language.html"
)
DOC_TYPES = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/"
    "topic/manual/using_security_policy_types.html"
)
DOC_BOOT = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/"
    "topic/manual/using_security_policies.html"
)
DOC_MONITOR = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/"
    "topic/manual/using_secpolgenerate_secure_system.html"
)
DOC_GENERATE = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/"
    "topic/s/secpolgenerate.html"
)
DOC_PUSH = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/"
    "topic/s/secpolpush.html"
)
DOC_ON = (
    "https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/"
    "topic/o/on.html"
)


@dataclass(frozen=True)
class _Command:
    file: str
    line: int
    text: str
    block: int
    tokens: tuple[str, ...]
    executable: str
    args: tuple[str, ...]
    on_type: str | None
    on_policy_path: str | None
    detached: bool
    aslr_disabled: bool


def _without_hash_comments(text: str) -> str:
    """Blank comments while preserving offsets and newlines for line numbers."""
    output: list[str] = []
    quote: str | None = None
    escaped = False
    comment = False
    for char in text:
        if char == "\n":
            output.append(char)
            comment = False
            escaped = False
            continue
        if comment:
            output.append(" ")
            continue
        if escaped:
            output.append(char)
            escaped = False
            continue
        if char == "\\" and quote:
            output.append(char)
            escaped = True
            continue
        if char in ("'", '"'):
            quote = None if quote == char else (char if quote is None else quote)
            output.append(char)
            continue
        if char == "#" and quote is None:
            output.append(" ")
            comment = True
            continue
        output.append(char)
    return "".join(output)


def _one_line(value: str) -> str:
    return " ".join(value.split())


def _policy_statements(text: str) -> list[tuple[int, str]]:
    clean = _without_hash_comments(text)
    statements: list[tuple[int, str]] = []
    start: int | None = None
    quote: str | None = None
    escaped = False
    for position, char in enumerate(clean):
        if start is None:
            if char.isspace():
                continue
            start = position
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if char in ("'", '"'):
            quote = None if quote == char else (char if quote is None else quote)
            continue
        if char == ";" and quote is None:
            statement = _one_line(clean[start : position + 1])
            statements.append((clean.count("\n", 0, start) + 1, statement))
            start = None
    return statements


def _scan_policy(item: InputFile, statements: list[tuple[int, str]],
                 findings: list[Finding]) -> None:
    for line, statement in statements:
        if re.fullmatch(
            r"type\s+default(?:\s*,[^;]+)?\s*;", statement,
            re.IGNORECASE,
        ):
            findings.append(Finding(
                "QNX-POL-DEFAULT-DECL", "low", item.path, line, statement,
                "The reserved default type has ID 0. QNX strongly recommends "
                "against using it for a process. Its declaration alone does not "
                "prove that any process runs with this type.",
                "Review references to default; give each long-lived process an "
                "explicit, dedicated type. Keep this declaration only if needed.",
                DOC_POLICY,
            ))

        path_rule = _match_path_rule(statement)
        paths = (
            [_unquote_policy_path(token) for token in _PATH_TOKEN_PATTERN.findall(path_rule["paths"])]
            if path_rule else []
        )
        if path_rule and path_rule["kind"].lower() == "allow_attach":
            root_file_types = [
                (root["ftype"] or "").removesuffix(":")
                for path in paths if (root := _ROOT_ATTACHMENT.fullmatch(path))
            ]
            if root_file_types:
                broad_file_types = [
                    name for name in root_file_types
                    if not name or name == "*" or name.endswith("+")
                ]
                name = (broad_file_types or root_file_types)[0]
                scope = (f"for regular opens and the {name[:-1]} file type"
                         if name.endswith("+") else
                         f"for the specified file type {name}" if name and name != "*" else
                         "for all file types" if name == "*" else "")
                findings.append(Finding(
                    "QNX-POL-ATTACH-ROOT-RECURSIVE",
                    "high" if broad_file_types else "medium",
                    item.path, line,
                    statement,
                    "This rule permits attachment at any path below /"
                    + (" " + scope if scope else "") + ". QNX documents "
                    "/... as an all-path attachment pattern; the effective "
                    "exposure depends on the source type, file type and target.",
                    "Replace /... with the paths this resource manager needs, "
                    "retaining a file-type prefix only where required.",
                    DOC_POLICY,
                ))
            if any(path.startswith("*/") for path in paths):
                findings.append(Finding(
                    "QNX-POL-ATTACH-ANY-FTYPE", "medium", item.path, line,
                    statement,
                    "The * source-text prefix requests any resmgr_attach() "
                    "file type for the path. QNX says this defeats the purpose "
                    "of restricting the attachment by file type; validate "
                    "the policy with secpolcompile before deployment.",
                    "Specify the required file type prefix, or use the plain "
                    "path only when _FTYPE_ANY is intended.",
                    DOC_POLICY,
                ))

        if path_rule and path_rule["kind"].lower() == "allow_link":
            if "/usr/lib/ldqnx-64.so.2" in paths:
                findings.append(Finding(
                    "QNX-POL-LINK-LOADER", "high", item.path, line, statement,
                    "QNX uses this path as an example of a rule that lets the "
                    "source type replace the dynamic linker with another target.",
                    "Remove this link permission unless the linker replacement is "
                    "an intentional, reviewed part of the boot design.",
                    DOC_POLICY,
                ))
            else:
                broad_path = next(
                    (path for path in paths if _policy_path_pattern_covers(
                        path, "/usr/lib/ldqnx-64.so.2")), None,
                )
                if broad_path:
                    findings.append(Finding(
                        "QNX-POL-LINK-LOADER-WILDCARD", "medium", item.path, line, statement,
                        f"The allow_link path pattern {broad_path} covers "
                        "/usr/lib/ldqnx-64.so.2. Review whether the source type needs "
                        "link permission across that scope.",
                        "Scope the rule to the specific link paths the source type needs.",
                        DOC_POLICY,
                    ))

        if re.search(
            r"\bgain_priv\s*:\s*[A-Za-z_][\w/-]*\s*:\s*\*\s*:\s*\*(?=\s|[};])",
            statement,
        ):
            findings.append(Finding(
                "QNX-POL-GAIN-PRIV-WILDCARD", "medium", item.path, line,
                statement,
                "For a custom class, * in both the permission and target-type "
                "positions denotes all permissions on all types. Actual gained "
                "privileges still depend on permitted type transitions.",
                "List only the permissions and target types needed for the "
                "intended type transition, then compile and review the policy.",
                DOC_POLICY,
            ))


_POLICY_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_TYPE_DECLARATION = re.compile(
    rf"type\s+({_POLICY_NAME})((?:\s*,\s*{_POLICY_NAME})*)\s*;"
)
_ATTRIBUTE_DECLARATION = re.compile(rf"attribute\s+({_POLICY_NAME})\s*;")
_PATH_PREFIX = rf"(?:\*:?|{_POLICY_NAME}\+?:)?"
_PATH_TOKEN = (
    rf"(?:{_PATH_PREFIX}/[^\s{{}};\"']*"
    rf'|{_PATH_PREFIX}"{_PATH_PREFIX}/(?:[^"\\]|\\.)*"'
    rf"|{_PATH_PREFIX}'{_PATH_PREFIX}/(?:[^'\\]|\\.)*')"
)
_PATH_SET = rf"(?:{_PATH_TOKEN}|\{{\s*{_PATH_TOKEN}(?:\s+{_PATH_TOKEN})*\s*\}})"
_PATH_TYPE_NAME = r"[A-Za-z_][A-Za-z0-9_-]*"
_PATH_SUBJECT = rf"(?:{_PATH_TYPE_NAME}|\{{\s*{_PATH_TYPE_NAME}(?:\s+{_PATH_TYPE_NAME})*\s*\}})"
_PATH_RULE = re.compile(
    rf"(?P<kind>allow_attach|allow_link)\s+(?P<subject>{_PATH_SUBJECT})\s+"
    rf"(?P<paths>{_PATH_SET})(?:\s+(?P<channel>{_PATH_TYPE_NAME}))?\s*;",
    re.IGNORECASE,
)
_PATH_TOKEN_PATTERN = re.compile(_PATH_TOKEN)
_ROOT_ATTACHMENT = re.compile(r"(?P<ftype>\*|[A-Za-z_]\w*\+?:)?/\.\.\.")
_LITERAL_TYPE = re.compile(_POLICY_NAME)


def _policy_path_pattern_covers(pattern: str, path: str) -> bool:
    """Match documented whole-name * and trailing ... policy path wildcards."""
    if not pattern.startswith("/") or not path.startswith("/"):
        return False
    parts, target = pattern.split("/"), path.split("/")
    recursive = parts[-1] == "..."
    prefix = parts[:-1] if recursive else parts
    if recursive and len(target) <= len(prefix):
        return False
    if not recursive and len(target) != len(prefix):
        return False
    return all(source == actual or (source == "*" and bool(actual))
               for source, actual in zip(prefix, target))


def _match_path_rule(statement: str) -> re.Match[str] | None:
    """Recognize the complete shape of a path rule before interpreting its paths."""
    match = _PATH_RULE.fullmatch(statement)
    if match and match["kind"].lower() == "allow_link" and match["channel"] is not None:
        return None
    return match


def _unquote_policy_path(token: str) -> str:
    if token[-1] in {'"', "'"}:
        prefix, _, body = token.partition(token[-1])
        return prefix + body[:-1]
    return token


def _startup_policy_bindings(
    policy: InputFile, statements: list[tuple[int, str]], launches: list[_Command],
) -> list[StartupPolicyBinding]:
    attributes: dict[str, SourceEvidence] = {}
    declarations: dict[str, list[SourceEvidence]] = {}
    memberships: dict[str, dict[str, SourceEvidence]] = {}
    path_rules: list[tuple[str, PolicyPathRule]] = []
    for line, statement in statements:
        source = SourceEvidence(policy.path, line, statement)
        if match := _ATTRIBUTE_DECLARATION.fullmatch(statement):
            attributes.setdefault(match[1], source)
        elif match := _TYPE_DECLARATION.fullmatch(statement):
            name, attribute_list = match.groups()
            declarations.setdefault(name, []).append(source)
            memberships.setdefault(name, {}).update(
                (attribute, attributes[attribute])
                for attribute in re.findall(_POLICY_NAME, attribute_list)
                if attribute in attributes
            )
        elif (match := _match_path_rule(statement)) and _LITERAL_TYPE.fullmatch(match["subject"]):
            path_rules.append((match["subject"], PolicyPathRule(match["kind"].lower(), source)))

    bindings = []
    for launch in launches:
        name = launch.on_type
        if name is None or not _LITERAL_TYPE.fullmatch(name):
            continue
        type_declarations = declarations.get(name, [])
        attribute_only = attributes.get(name) if not type_declarations else None
        member_of = memberships.get(name, {})
        matching_rules = [
            PolicyPathRule(rule.kind, rule.source, member_of.get(subject) if subject != name else None)
            for subject, rule in path_rules
            if (subject == name and attribute_only is None) or subject in member_of
        ]
        bindings.append(StartupPolicyBinding(
            SourceEvidence(launch.file, launch.line, launch.text),
            launch.executable, name, policy.path, list(type_declarations), matching_rules,
            explicit_policy_path=launch.on_policy_path,
            policy_association="candidate" if launch.on_policy_path is not None else "source_review",
            attribute_only=attribute_only,
        ))
    return bindings


def _logical_lines(text: str, *, first_line: int = 1) -> list[tuple[int, str]]:
    """Join common shell/cmd/PowerShell continuation lines."""
    result: list[tuple[int, str]] = []
    pending = ""
    pending_line = first_line
    for offset, raw in enumerate(text.splitlines()):
        line_number = first_line + offset
        line = raw.rstrip()
        if not pending:
            pending_line = line_number
        continuation = bool(line) and line[-1] in ("\\", "^", "`")
        if continuation:
            pending += line[:-1] + " "
        else:
            result.append((pending_line, pending + line))
            pending = ""
    if pending:
        result.append((pending_line, pending.rstrip()))
    return result


def _shell_words(text: str) -> tuple[str, ...]:
    try:
        return tuple(shlex.split(text, posix=True))
    except ValueError:
        # An unmatched shell quote does not justify a scanner finding.
        return ()


def _command_name(token: str) -> str:
    return re.split(r"[/\\]", token)[-1].lower().removesuffix(".exe")


def _mkqnx_commands(text: str) -> list[tuple[int, str, tuple[str, ...]]]:
    found: list[tuple[int, str, tuple[str, ...]]] = []
    for line, raw in _logical_lines(_without_hash_comments(text)):
        command = raw.strip()
        if not command:
            continue
        # Preserve backslashes in Windows executable paths.  Policy option
        # parsing below needs only the --secpol token, not full shell semantics.
        try:
            words = tuple(shlex.split(command, posix=False))
        except ValueError:
            words = ()
        words = tuple(word[1:-1] if len(word) > 1 and word[0] == word[-1]
                      and word[0] in ('"', "'") else word for word in words)
        if not words:
            continue
        if words[0] in ("$", ">", "&"):
            words = words[1:]
        if not words:
            continue
        executable = _command_name(words[0].strip('"\''))
        if executable == "mkqnximage":
            found.append((line, _one_line(command), words))
    return found


def _secpol_option(words: tuple[str, ...]) -> str | None:
    value: str | None = None
    for index, token in enumerate(words[1:], start=1):
        if token.startswith("--secpol="):
            value = token.split("=", 1)[1].strip('"\'').lower()
            if not value and index + 1 < len(words):
                value = words[index + 1].strip('"\'').lower()
        elif token == "--secpol" and index + 1 < len(words):
            value = words[index + 1].strip('"\'').lower()
    return value


def _long_option(words: tuple[str, ...], name: str) -> str | None:
    value: str | None = None
    for index, token in enumerate(words[1:], start=1):
        if token.startswith(name + "="):
            value = token.split("=", 1)[1].strip('"\'').lower()
        elif token == name and index + 1 < len(words):
            value = words[index + 1].strip('"\'').lower()
    return value


def _scan_mkqnximage(item: InputFile, production: bool,
                     findings: list[Finding], scope_notes: list[str]) -> None:
    commands = _mkqnx_commands(item.text)
    if not commands:
        scope_notes.append(
            f"{item.path}: no executable mkqnximage command was recognized; "
            "command fragments and configuration files were not interpreted."
        )
    for line, command, words in commands:
        if not production:
            continue
        if any(
            token == flag or token.startswith(flag + "=")
            for token in words
            for flag in (
                "--options", "--help", "--stop", "--wipe", "--getip",
                "--defaults",
            )
        ):
            continue
        mode = _secpol_option(words)
        if mode in ("no", "open"):
            explanation = (
                "QNX documents --secpol=no as disabling security policies."
                if mode == "no" else
                "QNX documents --secpol=open as a policy-generation mode "
                "where processes are unconstrained by default."
            )
            findings.append(Finding(
                "QNX-IMG-SECPOL-" + mode.upper(), "high", item.path, line,
                command, explanation + " This command is marked for deployment "
                "review; the generated target was not inspected.",
                "Build the deployment image with --secpol=secure and a reviewed "
                "compiled policy; verify the effective mkqnximage options.",
                DOC_MKQNXIMAGE,
            ))
        elif mode == "secure" and _long_option(words, "--policy") == "none":
            findings.append(Finding(
                "QNX-IMG-SECURE-WITHOUT-POLICY", "high", item.path, line,
                command,
                "QNX documents that --secpol=secure requires a policy. "
                "With --policy=none, the generated system will not boot.",
                "Supply a reviewed textual policy with --policy and rebuild "
                "the image; verify the resulting compiled policy in the IFS.",
                DOC_MKQNXIMAGE,
            ))
        elif mode == "secure" and _long_option(words, "--policy") is None:
            scope_notes.append(
                f"{item.path}:{line}: --secpol=secure is visible, but the "
                "policy source is not. Saved options or a configuration file "
                "may supply it; check mkqnximage --options and the generated image."
            )
        elif mode is None:
            findings.append(Finding(
                "QNX-IMG-SECPOL-UNSPECIFIED", "medium", item.path, line,
                command,
                "This visible command does not select --secpol=secure. QNX "
                "documents no as the default, but saved mkqnximage options or "
                "--config files may change the effective setting.",
                "Make the deployment mode explicit with --secpol=secure, and "
                "verify the effective options with mkqnximage --options.",
                DOC_MKQNXIMAGE,
            ))


_INLINE_START = re.compile(
    r'^\s*(?:(?P<attrs>\[[^\]\n]+\])\s+)?'
    r'(?P<name>"(?:\\.|[^"\\])*"|[^\s=]+)\s*=\s*\{',
    re.IGNORECASE,
)
_EXTERNAL_FILE = re.compile(
    r'^\s*(?:(?P<attrs>\[[^\]\n]+\])\s+)?'
    r'(?:"(?:\\.|[^"\\])*"|[^\s=]+)(?:\s*=\s*(?!\{)\S.*)?\s*$',
)
_CONTROL_FLOW = re.compile(r"^\s*(?:if|elif|else|fi|case|esac|for|while|do|done)\b")
_KNOWN_SERVICES = re.compile(
    r"^(?:slogger2|pipe|mqueue|random|pci-server|qconn|sshd|devb-[\w.-]+|"
    r"devc-[\w.-]+|io-[\w.-]+)$",
    re.IGNORECASE,
)
_SCRIPT_BUILTINS = {"display_msg", "procmgr_symlink", "reopen", "waitfor"}
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ON_WITH_ARG = {
    "-A", "-C", "-c", "-e", "-L", "-p", "-R", "-S", "-T", "-t",
    "-u", "-W", "-w", "-X",
}
_ON_WITHOUT_ARG = {"-ad", "-ae", "-d", "-E", "-h", "-s", "--critical"}


def _script_blocks(item: InputFile, scope_notes: list[str]) -> tuple[list[tuple[int, str, str]], bool, set[str]]:
    clean = _without_hash_comments(item.text)
    blocks: list[tuple[int, str, str]] = []
    position = 0
    script_attribute = False
    external_script = False
    script_targets: set[str] = set()
    duplicate_script_targets: set[str] = set()
    while position < len(clean):
        line_end = clean.find("\n", position)
        if line_end == -1:
            line_end = len(clean)
        line = clean[position:line_end]
        bare_attributes = re.fullmatch(r"\s*\[([^\]\n]+)\]\s*", line)
        if bare_attributes:
            attributes = bare_attributes.group(1).split()
            if "+script" in attributes:
                script_attribute = True
            elif "-script" in attributes:
                script_attribute = False
            position = line_end + 1
            continue
        match = _INLINE_START.match(line)
        if match is None:
            external = _EXTERNAL_FILE.fullmatch(line)
            if external is not None:
                attributes = (external.group("attrs") or "").strip("[]").split()
                external_script |= "+script" in attributes or (
                    script_attribute and "-script" not in attributes
                )
            position = line_end + 1
            continue
        local_attributes = (match.group("attrs") or "").strip("[]").split()
        is_script = (
            ("+script" in local_attributes)
            or (script_attribute and "-script" not in local_attributes)
        )
        body_start = position + match.end()
        depth = 1
        cursor = body_start
        quote: str | None = None
        escaped = False
        while cursor < len(clean) and depth:
            char = clean[cursor]
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char in ("'", '"'):
                quote = None if quote == char else (char if quote is None else quote)
            elif quote is None and char == "{":
                depth += 1
            elif quote is None and char == "}":
                depth -= 1
            cursor += 1
        if depth:
            if is_script:
                scope_notes.append(
                    f"{item.path}:{clean.count(chr(10), 0, position) + 1}: "
                    "inline script block is incomplete; it was not analyzed."
                )
            break
        if is_script:
            target = match.group("name").strip('"')
            if target in script_targets:
                duplicate_script_targets.add(target)
            script_targets.add(target)
            blocks.append((clean.count("\n", 0, body_start) + 1,
                           clean[body_start : cursor - 1], target))
        position = cursor
    if not blocks:
        if item.path.lower().endswith((".sh", ".script")):
            blocks.append((1, clean, item.path))
        else:
            scope_notes.append(
                f"{item.path}: no visible startup-script block was found; "
                "[+include] files and external startup scripts are outside this input."
            )
    return blocks, external_script, duplicate_script_targets


def _on_target(words: tuple[str, ...]) -> tuple[str | None, str | None, bool, bool, int]:
    on_type: str | None = None
    policy_path: str | None = None
    detached = False
    aslr_disabled = False
    index = 1
    while index < len(words):
        token = words[index]
        if token in _ON_WITHOUT_ARG:
            detached |= token == "-d"
            aslr_disabled |= token == "-ad"
            index += 1
        elif token[:2] in _ON_WITH_ARG:
            flag = token[:2]
            argument = token[2:]
            if len(token) == 2:
                index += 1
                if index == len(words):
                    break
                argument = words[index]
            if flag == "-T":
                on_type = argument
            elif flag == "-S":
                policy_path = argument
            detached |= flag == "-t"
            index += 1
        elif token.startswith("-"):
            # Unknown option: avoid guessing which later token is executable.
            index = len(words)
            break
        else:
            break
    return on_type, policy_path, detached, aslr_disabled, index


def _commands_in_block(item: InputFile, block: int, first_line: int,
                       body: str) -> list[_Command]:
    result: list[_Command] = []
    for offset, raw in enumerate(body.splitlines()):
        line = first_line + offset
        # mkifs script lines are command lines, not general shell statements.
        part = re.sub(r"^\s*(?:\[[^]\n]+\]\s*)+", "", raw).strip()
        if not part or _CONTROL_FLOW.match(part):
            continue
        # A bare trailing ampersand marks background startup. A closing
        # quote or an odd number of backslashes makes it a literal argument.
        background = bool(re.search(r"(?<![\\&])(?:\\\\)*&$", part))
        words = _shell_words(part[:-1] if background else part)
        first = 0
        while first < len(words) and _ENV_ASSIGNMENT.match(words[first]):
            first += 1
        if first == len(words):
            continue
        words = words[first:]
        on_type: str | None = None
        policy_path: str | None = None
        detached = False
        aslr_disabled = False
        target = 0
        if _command_name(words[0]) in ("on", "qon"):
            on_type, policy_path, detached, aslr_disabled, target = _on_target(words)
        if target >= len(words):
            continue
        result.append(_Command(
            item.path, line, _one_line(part), block, words,
            _command_name(words[target]), words[target + 1 :], on_type,
            policy_path, detached or background, aslr_disabled,
        ))
    return result


def _has_generator_options(args: tuple[str, ...]) -> bool:
    takes_value = {"-c", "-f", "-L", "-r", "-S", "-s", "-T"}
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in takes_value:
            skip_next = True
            continue
        if arg in ("-u", "-t") or (arg.startswith("-t") and len(arg) > 2):
            return True
        if arg.startswith("-") and not arg.startswith("--"):
            # QNX documents the no-argument flags as [-lNnuv].  A grouped
            # -u (e.g. -nvu) is still generation mode.
            cluster = arg[1:]
            for char in cluster:
                if char in ("u", "t"):
                    return True
                if char not in "lNnv":
                    break
    return False


def _is_service_or_detached(command: _Command) -> bool:
    return bool(
        _KNOWN_SERVICES.fullmatch(command.executable)
        or (command.detached and command.executable not in _SCRIPT_BUILTINS)
    )


def _scan_buildfile(item: InputFile, production: bool, result: ScanResult) -> list[_Command]:
    blocks, external_script, duplicate_script_targets = _script_blocks(item, result.scope_notes)
    commands = [
        command
        for block_index, (first_line, body, _) in enumerate(blocks, start=1)
        for command in _commands_in_block(item, block_index, first_line, body)
    ]
    ambiguous_blocks = {index for index, (_, _, target) in enumerate(blocks, start=1)
                        if target in duplicate_script_targets}
    # mkifs concatenates visible [+script] files in buildfile order.  An
    # inclusion or external script can insert unseen commands, so suppress
    # source-order conclusions when either is present.
    clean = _without_hash_comments(item.text)
    has_unresolved = external_script or bool(re.search(
        r"\[[^\]\n]*\+include(?:\s|\])", clean
    ))
    has_control_flow = any(
        _CONTROL_FLOW.match(line.strip())
        for _, body, _ in blocks for line in body.splitlines()
    )
    reliable_order = not has_unresolved and not has_control_flow and not duplicate_script_targets
    if duplicate_script_targets:
        result.scope_notes.append(
            f"{item.path}: duplicate inline startup-script target names may be "
            "ignored or rejected by mkifs; findings for those scripts and "
            "source-order enforcement findings were withheld. Check the resulting image."
        )
    if has_unresolved:
        result.scope_notes.append(
            f"{item.path}: included or external script content may alter "
            "the boot order; no enforcement-order finding was inferred."
        )
    pushes = [index for index, command in enumerate(commands)
              if command.executable == "secpolpush"]
    service_starts = [index for index, command in enumerate(commands)
                      if _is_service_or_detached(command)
                      and command.executable not in {"secpolpush", "secpolgenerate"}]
    if production and service_starts and not pushes:
        result.scope_notes.append(
            f"{item.path}: service startup is visible, but no direct secpolpush "
            "was observed. Verify where the complete boot sequence applies the policy."
        )
    if production and reliable_order and pushes and commands[pushes[0]].detached:
        first_foreground_push = next(
            (index for index in pushes if not commands[index].detached), len(commands)
        )
        if any(pushes[0] < index < first_foreground_push for index in service_starts):
            push = commands[pushes[0]]
            result.scope_notes.append(
                f"{item.path}:{push.line}: this background secpolpush may still "
                "be running when a later service starts. Verify that the policy "
                "is applied before services start."
            )
    for index, command in enumerate(commands):
        event: str | None = None
        detail = ""
        if command.executable == "secpolpush":
            event = "policy_push"
            detail = "Source-order command to push the compiled policy."
        elif command.executable == "secpolgenerate" and not (
            command.args and command.args[0] == "-C"
        ):
            event = "policy_generator_start"
            detail = "Source-order secpolgenerate invocation."
        elif command.on_type is not None:
            event = "typed_process_start"
            detail = (f"Source-order start of {command.executable} "
                      f"with type {command.on_type}.")
        elif _KNOWN_SERVICES.fullmatch(command.executable):
            event = "service_start"
            detail = (f"Source-order start of {command.executable} "
                      "without an explicit type on this line.")
        elif _is_service_or_detached(command):
            event = "background_process_start"
            detail = f"Source-order background start of {command.executable}."
        if event is not None:
            if command.block in ambiguous_blocks:
                detail += " Duplicate script target may be ignored or rejected by mkifs."
            result.timeline.append(TimelineEvent(
                len(result.timeline) + 1, item.path, command.line,
                event, command.text, detail,
            ))

        if not production or command.block in ambiguous_blocks:
            continue
        if command.on_type and command.on_type.lower() == "default":
            result.findings.append(Finding(
                "QNX-BOOT-DEFAULT-TYPE", "high", item.path,
                command.line, command.text,
                "This startup command explicitly assigns the reserved "
                "default security type (ID 0) to a process. QNX strongly "
                "recommends against using default as a process type.",
                "Assign a dedicated declared security type to this process.",
                DOC_POLICY,
            ))
        if command.aslr_disabled:
            result.findings.append(Finding(
                "QNX-BOOT-ASLR-DISABLED", "medium", item.path,
                command.line, command.text,
                "The on -ad option disables address space layout "
                "randomization for the launched process.",
                "Remove -ad unless disabling ASLR is a documented "
                "requirement for this process.", DOC_ON,
            ))
        if command.executable == "secpolgenerate" and not (
            command.args and command.args[0] == "-C"
        ):
            generator_mode = _has_generator_options(command.args)
            before_push = reliable_order and bool(pushes) and index < pushes[0]
            if generator_mode or before_push:
                result.findings.append(Finding(
                    "QNX-BOOT-GENERATOR-IN-DEPLOYMENT", "high", item.path,
                    command.line, command.text,
                    "This visible startup invokes secpolgenerate "
                    + ("with -u or -t, which QNX says not to use on a secure "
                       "system." if generator_mode else
                       "before the later secpolpush. QNX describes secure "
                       "monitoring as running it after the policy push.")
                    + " The target's effective policy was not observed.",
                    "For policy generation, remove the invocation from the "
                    "deployment startup. If monitoring is intended, start "
                    "secpolgenerate after secpolpush without -u or -t, "
                    "with its own type and policy rules.",
                    DOC_GENERATE if generator_mode else DOC_MONITOR,
                ))
        if (reliable_order and pushes and index == pushes[0]
                and service_starts and service_starts[0] < index):
            service = commands[service_starts[0]]
            result.findings.append(Finding(
                "QNX-BOOT-PUSH-AFTER-SERVICE", "high", item.path,
                service.line,
                f"{service.line}: {service.text}  |  "
                f"{command.line}: {command.text}",
                "The visible inline scripts start a known service or "
                "a background process (marked by &, on -d, or on -t) "
                "before the first secpolpush. "
                "QNX says policy enforcement begins at secpolpush and "
                "resource managers should start after it.",
                "Push the compiled policy before starting this "
                "process; verify the actual boot sequence.",
                DOC_BOOT,
            ))
    return [
        command for command in commands
        if command.on_type is not None and command.block not in ambiguous_blocks
    ]


def scan(inputs: list[InputFile], production: bool = True) -> ScanResult:
    """Scan supplied QNX 8.0 source text for documented deployment risks.

    ``production`` selects deployment-oriented rules; policy review rules are
    reported in both profiles. The result can be serialized with ``to_dict`` or
    ``to_json``. Inputs are echoed so callers can preserve exact source context.
    """
    for item in inputs:
        if item.kind not in ("mkqnximage", "buildfile", "policy"):
            raise ValueError(f"Unsupported input kind: {item.kind!r}")
    result = ScanResult(inputs=list(inputs))
    launches: list[_Command] = []
    policies: list[tuple[InputFile, list[tuple[int, str]]]] = []
    for item in inputs:
        if item.kind == "mkqnximage":
            _scan_mkqnximage(item, production, result.findings,
                             result.scope_notes)
        elif item.kind == "buildfile":
            launches.extend(_scan_buildfile(item, production, result))
        else:
            statements = _policy_statements(item.text)
            _scan_policy(item, statements, result.findings)
            policies.append((item, statements))
    if launches:
        for policy, statements in policies:
            result.startup_policy_bindings.extend(
                _startup_policy_bindings(policy, statements, launches)
            )
    if result.startup_policy_bindings:
        result.scope_notes.append(
            "Startup policy bindings compare literal on -T launches with each "
            "supplied policy independently. They show explicit declarations and "
            "single-subject allow_attach and allow_link rules, including "
            "previously declared attributes named on a type declaration. "
            "Policy selection and effective permissions require separate verification."
        )
        if any(binding.explicit_policy_path is not None for binding in result.startup_policy_bindings):
            result.scope_notes.append(
                "An explicit on -S path selects a compiled policy. "
                "Supplied text is candidate evidence for those launches until it is matched to that binary."
            )
    result.scope_notes.append(
        "Static review of supplied text only: configuration files, saved "
        "mkqnximage options, buildfile includes, external scripts, branches, "
        "compiled policy and target behavior are not resolved. A clean result "
        "does not prove that the deployed system is secure."
    )
    return result
