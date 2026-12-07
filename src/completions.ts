/**
 * Shell completion scripts, generated from one data table so the three flavors cannot
 * drift apart. `vapt completions <shell>` prints them; install paths live in the CLI
 * reference. Value flags complete file paths where the shell supports it.
 */

export const COMPLETION_SHELLS = ["bash", "zsh", "fish"] as const;

interface CommandSpec {
  name: string;
  help: string;
  flags?: string[];
  subcommands?: string[];
  valueFlags?: string[]; // flags whose value is a path — complete files after them
}

const COMMANDS: CommandSpec[] = [
  { name: "setup", help: "Connect a provider, API key and model" },
  { name: "init", help: "Scaffold an engagement workspace", flags: ["-d", "--dir"], valueFlags: ["-d", "--dir"] },
  { name: "workspace", help: "Manage multi-engagement workspaces", subcommands: ["list", "create", "use", "current"] },
  {
    name: "triage",
    help: "Triage findings",
    flags: [
      "-f",
      "--findings",
      "-s",
      "--scope",
      "-c",
      "--cache",
      "-o",
      "--out",
      "--id",
      "--json",
      "--sarif",
      "--fail-on",
      "--fail-on-unverified",
      "-q",
      "--quiet",
    ],
    valueFlags: ["-f", "--findings", "-s", "--scope", "-c", "--cache", "-o", "--out", "--id", "--fail-on"],
  },
  {
    name: "report",
    help: "Compile the full VAPT report",
    flags: [
      "-f",
      "--findings",
      "-s",
      "--scope",
      "-c",
      "--cache",
      "-o",
      "--out",
      "--html",
      "--json",
      "--sarif",
      "--fail-on",
      "--fail-on-unverified",
      "-q",
      "--quiet",
    ],
    valueFlags: ["-f", "--findings", "-s", "--scope", "-c", "--cache", "-o", "--out", "--fail-on"],
  },
  {
    name: "diff",
    help: "Compare baseline and re-test findings",
    flags: [
      "-b",
      "--baseline",
      "-c",
      "--current",
      "-s",
      "--scope",
      "-o",
      "--out",
      "--html",
      "--json",
      "--fail-on",
      "--fail-on-new",
      "-q",
      "--quiet",
    ],
    valueFlags: ["-b", "--baseline", "-c", "--current", "-s", "--scope", "-o", "--out", "--fail-on", "--fail-on-new"],
  },
  { name: "skills", help: "List scan skills and audit knowledge packs", flags: ["--dir"], valueFlags: ["--dir"] },
  {
    name: "scan",
    help: "Run a scope-pinned scan skill",
    flags: ["--skill", "--target", "-s", "--scope", "-o", "--out", "--ledger", "--dry-run", "-y", "--yes", "-q", "--quiet"],
    valueFlags: ["--skill", "--target", "-s", "--scope", "-o", "--out", "--ledger"],
  },
  {
    name: "audit",
    help: "Audit local source code",
    flags: ["-t", "--target", "-k", "--knowledge", "-o", "--out", "--ledger", "--max-bytes", "--chunk-bytes", "-q", "--quiet"],
    valueFlags: ["-t", "--target", "-k", "--knowledge", "-o", "--out", "--ledger", "--max-bytes", "--chunk-bytes"],
  },
  { name: "completions", help: "Print a shell completion script", subcommands: [...COMPLETION_SHELLS] },
  { name: "help", help: "Show help for a command" },
];

const flagWords = (c: CommandSpec): string[] => [...(c.subcommands ?? []), ...(c.flags ?? [])];

/** `-f|--findings|…` — a case pattern matching every value flag. */
const valueFlagPattern = (): string => [...new Set(COMMANDS.flatMap((c) => c.valueFlags ?? []))].join("|");

export function completionScript(shell: string): string | undefined {
  if (shell === "bash") return bash();
  if (shell === "zsh") return zsh();
  if (shell === "fish") return fish();
  return undefined;
}

function bash(): string {
  const commandNames = COMMANDS.map((c) => c.name).join(" ");
  const cases = COMMANDS.filter((c) => flagWords(c).length > 0)
    .map((c) => `    ${c.name}) COMPREPLY=($(compgen -W "${flagWords(c).join(" ")}" -- "$cur")) ;;`)
    .join("\n");
  const valueCase = `  case "$prev" in\n    ${valueFlagPattern()}) COMPREPLY=($(compgen -f -- "$cur")); return 0 ;;\n  esac\n\n`;
  return `# vapt bash completion — source it, or drop it in a bash-completion.d directory
_vapt() {
  local cur prev
  cur="\${COMP_WORDS[COMP_CWORD]}"
  prev="\${COMP_WORDS[COMP_CWORD - 1]}"

  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W "${commandNames}" -- "$cur"))
    return 0
  fi

${valueCase}  case "\${COMP_WORDS[1]}" in
${cases}
  esac
  return 0
}
complete -F _vapt vapt
`;
}

function zsh(): string {
  const commandRows = COMMANDS.map((c) => `    '${c.name}:${c.help.replace(/'/g, "")}'`).join("\n");
  const cases = COMMANDS.filter((c) => flagWords(c).length > 0)
    .map((c) => `    ${c.name}) offer=(${flagWords(c).join(" ")}) ;;`)
    .join("\n");
  const valueCase = `  case "\${words[CURRENT - 1]}" in\n    ${valueFlagPattern()}) _files; return ;;\n  esac\n\n`;
  return `#compdef vapt
# vapt zsh completion — install as a file named _vapt somewhere on your $fpath
_vapt() {
  local -a commands offer
  commands=(
${commandRows}
  )

  if (( CURRENT == 2 )); then
    _describe -t commands 'vapt command' commands
    return
  fi

${valueCase}  offer=()
  case "\${words[2]}" in
${cases}
  esac

  (( \${#offer[@]} )) && compadd -a offer
}
_vapt "$@"
`;
}

function fish(): string {
  const quote = (s: string): string => s.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  const lines: string[] = [
    "# vapt fish completion — copy to ~/.config/fish/completions/vapt.fish",
    "complete -c vapt -f",
    ...COMMANDS.map((c) => `complete -c vapt -n __fish_use_subcommand -a ${c.name} -d '${quote(c.help)}'`),
  ];
  for (const c of COMMANDS) {
    if (c.subcommands?.length) {
      lines.push(`complete -c vapt -n "__fish_seen_subcommand_from ${c.name}" -a '${c.subcommands.join(" ")}'`);
    }
    for (const flag of c.flags ?? []) {
      const short = /^-[^-]/.test(flag) ? ` -s ${flag.slice(1)}` : "";
      const long = flag.startsWith("--") ? ` -l ${flag.slice(2)}` : "";
      const takesValue = (c.valueFlags ?? []).includes(flag) ? " -r -F" : "";
      lines.push(`complete -c vapt -n "__fish_seen_subcommand_from ${c.name}"${short}${long}${takesValue}`);
    }
  }
  return `${lines.join("\n")}\n`;
}
