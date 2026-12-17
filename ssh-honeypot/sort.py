# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The sort command: orders lines from files and/or standard input,
# ABOUTME: with the common GNU options (-r -n -u -f -b) in the C locale.

"""
This module contains the sort command
"""

from __future__ import annotations

import getopt
import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}

_LEADING_NUMBER = re.compile(r"\s*([+-]?(?:\d+\.?\d*|\.\d+))")


class Command_sort(HoneyPotCommand):
    """
    sort command -- a practical subset of GNU coreutils sort.
    """

    consumes_stdin = True

    def __init__(self, protocol, *args):
        super().__init__(protocol, *args)
        # Standard input typed at the terminal, sorted at end of file.
        self.typed = bytearray()
        self.collected: list[str] = []
        self.reverse = False
        self.numeric = False
        self.unique = False
        self.fold = False
        self.ignore_blanks = False

    def version(self) -> None:
        self.write(
            "sort (GNU coreutils) 9.1\n"
            "Copyright (C) 2022 Free Software Foundation, Inc.\n"
            "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
            "This is free software: you are free to change and redistribute it.\n"
            "There is NO WARRANTY, to the extent permitted by law.\n"
            "\n"
            "Written by Mike Haertel and Paul Eggert.\n"
        )

    def help(self) -> None:
        self.write(
            "Usage: sort [OPTION]... [FILE]...\n"
            "Write sorted concatenation of all FILE(s) to standard output.\n\n"
            "With no FILE, or when FILE is -, read standard input.\n\n"
            "  -b, --ignore-leading-blanks  ignore leading blanks\n"
            "  -f, --ignore-case            fold lower case to upper case characters\n"
            "  -n, --numeric-sort           compare according to string numerical value\n"
            "  -r, --reverse                reverse the result of comparisons\n"
            "  -u, --unique                 output only the first of an equal run\n"
            "      --help     display this help and exit\n"
            "      --version  output version information and exit\n"
        )

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "bfnru",
                [
                    "ignore-leading-blanks",
                    "ignore-case",
                    "numeric-sort",
                    "reverse",
                    "unique",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"sort: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'sort --help' for more information.\n")
            self.exit(2)
            return

        for opt, _arg in optlist:
            if opt in ("-r", "--reverse"):
                self.reverse = True
            elif opt in ("-n", "--numeric-sort"):
                self.numeric = True
            elif opt in ("-u", "--unique"):
                self.unique = True
            elif opt in ("-f", "--ignore-case"):
                self.fold = True
            elif opt in ("-b", "--ignore-leading-blanks"):
                self.ignore_blanks = True
            elif opt == "--help":
                self.help()
                self.exit()
                return
            elif opt == "--version":
                self.version()
                self.exit()
                return

        # None stands for standard input named by no operand at all.
        self.pending: list[str | None] = list(args) if args else [None]
        self.stdin_read = False
        self.process_pending()

    def process_pending(self) -> None:
        """Read each operand in order; typed standard input pauses this until
        end of file, when eofReceived resumes it."""
        while self.pending:
            name = self.pending[0]
            if name is None or name == "-":
                if self.input_data is None and not self.stdin_read:
                    return
                data = b"" if self.stdin_read else (self.input_data or b"")
                self.stdin_read = True
                self.pending.pop(0)
                self.collect(data)
                continue
            self.pending.pop(0)
            path = self.fs.resolve_path(name, self.cwd)
            if self.fs.isdir(path):
                self.errorWrite(f"sort: read failed: {name}: Is a directory\n")
                self.exit_code = 2
                continue
            try:
                contents = self.fs.file_contents(path)
            except FileNotFound:
                self.errorWrite(
                    f"sort: cannot read: {name}: No such file or directory\n"
                )
                self.exit_code = 2
                continue
            self.collect(contents)
        self.emit()

    def collect(self, data: bytes) -> None:
        text = data.decode("utf-8", "replace")
        lines = text.split("\n")
        # A trailing newline does not introduce a final empty line.
        if lines and lines[-1] == "":
            lines.pop()
        self.collected.extend(lines)

    def _key(self, line: str) -> str:
        key = line.lstrip() if self.ignore_blanks else line
        return key.casefold() if self.fold else key

    def _numeric_key(self, line: str):
        match = _LEADING_NUMBER.match(line)
        value = float(match.group(1)) if match else float("-inf")
        return (value, self._key(line))

    def emit(self) -> None:
        keyfn = self._numeric_key if self.numeric else self._key
        lines = sorted(self.collected, key=keyfn)
        if self.reverse:
            lines.reverse()
        if self.unique:
            deduped: list[str] = []
            previous: object = object()
            for line in lines:
                current = self._key(line)
                if current != previous:
                    deduped.append(line)
                    previous = current
            lines = deduped
        for line in lines:
            self.write(line + "\n")
        self.exit()

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="sort",
            input=line,
        )
        self.typed += line.encode("utf8") + b"\n"

    def eofReceived(self) -> None:
        if self.exited:
            return
        live = self.stdin_log_contents()
        self.input_data = live if live is not None else bytes(self.typed)
        self.process_pending()


commands["/usr/bin/sort"] = Command_sort
commands["/bin/sort"] = Command_sort
commands["sort"] = Command_sort
