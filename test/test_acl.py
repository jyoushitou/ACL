#!/usr/bin/env python3
"""ACL 组件的 Python 黑盒测试。

测试通过 example 生成的可执行文件 acl_example 验证公开 API 包装出的实际行为：
  - 场景列表与预期场景集合一致
  - 每个场景的 Decision 与 reason 正确
  - 全量运行与单场景运行结果一致
  - JSON / 文本规则文件加载成功，错误文件被拒绝
  - 非法参数、未知场景以非 0 退出码报告 ACL_ERROR

默认按 --exe / ACL_EXAMPLE 环境变量 / 仓库 build*、out* 目录自动查找 acl_example。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
RESULT_RE = re.compile(r"ACL_RESULT case=(\S+) decision=(\S+) reason=(.*)$")
CASE_RE = re.compile(r"ACL_CASE (\S+)")
INFO_RE = re.compile(r"ACL_INFO rules=(\d+)")
ACTION_RE = re.compile(r"ACL_ACTION (\S+)")
STRESS_RE = re.compile(r"ACL_STRESS_OK checks=(\d+) reloads=(\d+)")
REPO_ROOT = Path(__file__).resolve().parent.parent

# 场景名 -> (Decision, reason)；与 example/main.cpp 中的规则表一一对应
EXPECTED: Dict[str, Tuple[str, str]] = {
    "public_anonymous": ("Allow", "public access"),
    "protected_anonymous": ("Unauthenticated", "authentication required"),
    "unauthenticated_even_with_permission": ("Unauthenticated", "authentication required"),
    "authenticated_without_permissions": ("Allow", "authenticated access"),
    "any_permission_allowed": ("Allow", "permission requirements satisfied"),
    "any_permission_missing": ("Forbidden", "missing any of required permissions: course.edit"),
    "all_permissions_allowed": ("Allow", "permission requirements satisfied"),
    "all_permissions_partial": ("Forbidden", "missing required permissions: report.export"),
    "any_role_allowed": ("Allow", "role requirements satisfied"),
    "any_role_missing": ("Forbidden", "missing any of required roles: admin, operator"),
    "all_roles_allowed": ("Allow", "role requirements satisfied"),
    "all_roles_partial": ("Forbidden", "missing required roles: security"),
    "role_and_permission_allowed": ("Allow", "role and permission requirements satisfied"),
    "role_and_permission_missing_permission": (
        "Forbidden",
        "missing any of required permissions: billing.refund",
    ),
    "role_and_permission_missing_role": ("Forbidden", "missing any of required roles: finance"),
    "role_does_not_imply_permission": ("Forbidden", "missing any of required permissions: course.edit"),
    "permission_is_case_sensitive": ("Forbidden", "missing any of required permissions: course.edit"),
    "unknown_action_fail_closed": ("Forbidden", "no rule registered for action: unknown.action"),
    "replaced_rule_old_permission_denied": (
        "Forbidden",
        "missing any of required permissions: course.archive",
    ),
    "replaced_rule_new_permission_allowed": ("Allow", "permission requirements satisfied"),
    "removed_rule_fail_closed": ("Forbidden", "no rule registered for action: health.check"),
    "wildcard_required_permission_allowed": ("Allow", "permission requirements satisfied"),
    "wildcard_required_permission_missing": (
        "Forbidden",
        "missing any of required permissions: course.*",
    ),
    "wildcard_owned_permission_allowed": ("Allow", "permission requirements satisfied"),
    "wildcard_owned_role_allowed": ("Allow", "role requirements satisfied"),
    "wildcard_super_permission_allowed": ("Allow", "permission requirements satisfied"),
}

EXPECTED_ACTIONS = [
    "admin.secret",
    "admin.users.list",
    "audit.review",
    "billing.refund",
    "course.archive",
    "course.edit",
    "course.manage",
    "health.check",
    "ops.restart",
    "profile.view",
    "report.export",
    "reports.view",
]


def _candidate_names() -> Tuple[str, ...]:
    """当前平台可能使用的 acl_example 文件名。"""
    return ("acl_example.exe", "acl_example") if os.name == "nt" else ("acl_example",)


def resolve_example(explicit: Optional[str] = None) -> Optional[Path]:
    """解析 acl_example 路径。

    显式指定的路径不存在时抛出 FileNotFoundError；未指定且自动查找不到时返回 None。
    """
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError("指定的 acl_example 不存在: {0}".format(path))
        return path

    env_path = os.environ.get("ACL_EXAMPLE")
    if env_path:
        path = Path(env_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError("ACL_EXAMPLE 指向的文件不存在: {0}".format(path))
        return path

    candidates: List[Path] = []
    for pattern in ("build*", "out*"):
        for directory in REPO_ROOT.glob(pattern):
            if not directory.is_dir():
                continue
            for name in _candidate_names():
                candidates.extend(path for path in directory.rglob(name) if path.is_file())
    if not candidates:
        return None
    # 多次构建并存时优先最新的产物
    return max(set(candidates), key=lambda path: path.stat().st_mtime)


def parse_results(output: str) -> Dict[str, Tuple[str, str]]:
    """从 acl_example 的 stdout 中提取 ACL_RESULT 标记。"""
    results: Dict[str, Tuple[str, str]] = {}
    for raw_line in output.splitlines():
        line = ANSI_RE.sub("", raw_line)
        match = RESULT_RE.search(line)
        if match:
            case_name, decision, reason = match.groups()
            results[case_name] = (decision, reason.strip())
    return results


class AclExampleTests(unittest.TestCase):
    """acl_example 黑盒测试集合。"""

    example_path: Optional[Path] = None
    _workdir: Optional[tempfile.TemporaryDirectory] = None

    @classmethod
    def setUpClass(cls) -> None:
        if cls.example_path is None:
            cls.example_path = resolve_example(os.environ.get("ACL_EXAMPLE"))
        if cls.example_path is None:
            raise unittest.SkipTest(
                "未找到 acl_example；请先构建项目，或用 --exe / ACL_EXAMPLE 指定路径"
            )
        # 每个测试进程使用临时工作目录，避免 Utils 的日志文件污染仓库
        cls._workdir = tempfile.TemporaryDirectory(prefix="acl-python-test-")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._workdir is not None:
            cls._workdir.cleanup()
            cls._workdir = None

    @classmethod
    def _write_rule_file(cls, name: str, content: str) -> Path:
        if cls._workdir is None:
            raise RuntimeError("测试夹具尚未初始化")
        path = Path(cls._workdir.name) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    @classmethod
    def run_example(cls, *args: str) -> subprocess.CompletedProcess:
        if cls.example_path is None or cls._workdir is None:
            raise RuntimeError("测试夹具尚未初始化")
        return subprocess.run(
            [str(cls.example_path), *args],
            cwd=cls._workdir.name,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    def test_list_matches_expected_scenarios(self) -> None:
        completed = self.run_example("--list")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        names = CASE_RE.findall(ANSI_RE.sub("", completed.stdout))
        self.assertEqual(len(names), len(set(names)), "场景名不应重复")
        self.assertEqual(set(names), set(EXPECTED))
        self.assertEqual(len(names), len(EXPECTED))

    def test_each_scenario_decision_and_reason(self) -> None:
        for case_name, expected in EXPECTED.items():
            with self.subTest(case=case_name):
                completed = self.run_example("--case", case_name)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                results = parse_results(completed.stdout)
                self.assertEqual(len(results), 1, completed.stdout)
                self.assertIn(case_name, results)
                self.assertEqual(results[case_name], expected)

    def test_run_all_matches_expected(self) -> None:
        completed = self.run_example()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        results = parse_results(completed.stdout)
        self.assertEqual(results, EXPECTED)

    def test_unknown_case_is_reported(self) -> None:
        completed = self.run_example("--case", "no_such_case")
        self.assertNotEqual(completed.returncode, 0)
        output = ANSI_RE.sub("", completed.stdout + completed.stderr)
        self.assertIn("ACL_ERROR", output)
        self.assertIn("no_such_case", output)
        self.assertEqual(parse_results(completed.stdout), {})

    def test_missing_case_value_is_rejected(self) -> None:
        completed = self.run_example("--case")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("ACL_ERROR", ANSI_RE.sub("", completed.stdout + completed.stderr))

    def test_unknown_option_is_rejected(self) -> None:
        completed = self.run_example("--not-an-option")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("ACL_ERROR", ANSI_RE.sub("", completed.stdout + completed.stderr))

    def test_help_lists_modes(self) -> None:
        completed = self.run_example("--help")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        output = ANSI_RE.sub("", completed.stdout)
        for option in ("--rules", "--list", "--case", "--info", "--stress", "--help"):
            self.assertIn(option, output)

    def test_info_lists_builtin_and_file_rules(self) -> None:
        for rule_file in (
            None,
            REPO_ROOT / "example" / "rules.json",
            REPO_ROOT / "example" / "rules.txt",
        ):
            with self.subTest(file=str(rule_file)):
                args = ["--info"]
                if rule_file is not None:
                    args += ["--rules", str(rule_file)]
                completed = self.run_example(*args)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                output = ANSI_RE.sub("", completed.stdout)
                self.assertEqual(INFO_RE.findall(output), [str(len(EXPECTED_ACTIONS))])
                names = ACTION_RE.findall(output)
                self.assertEqual(names, sorted(names), "动作名应按字典序返回")
                self.assertEqual(names, EXPECTED_ACTIONS)

    def test_concurrent_reload_is_safe(self) -> None:
        completed = self.run_example(
            "--rules", str(REPO_ROOT / "example" / "rules.json"), "--stress"
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        output = ANSI_RE.sub("", completed.stdout)
        match = STRESS_RE.search(output)
        self.assertIsNotNone(match, output)
        checks = int(match.group(1))
        reloads = int(match.group(2))
        self.assertGreater(checks, 0)
        self.assertEqual(reloads, 50)

    def test_sample_json_and_text_files_match_policy(self) -> None:
        expected = dict(EXPECTED)
        # 示例规则文件保留 health.check，因此这个场景在文件模式下应放行
        expected["removed_rule_fail_closed"] = ("Allow", "public access")
        for filename in ("rules.json", "rules.txt"):
            with self.subTest(file=filename):
                rule_file = REPO_ROOT / "example" / filename
                self.assertTrue(rule_file.is_file(), str(rule_file))
                completed = self.run_example("--rules", str(rule_file))
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(parse_results(completed.stdout), expected)

    def test_auto_detect_extension_is_case_insensitive(self) -> None:
        json_file = self._write_rule_file(
            "RULES.JSON",
            '[{"action": "health.check", "require_authentication": false}]',
        )
        text_file = self._write_rule_file("RULES.TEXT", "health.check public\n")
        for rule_file in (json_file, text_file):
            with self.subTest(file=rule_file.name):
                completed = self.run_example(
                    "--rules", str(rule_file), "--case", "public_anonymous"
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(
                    parse_results(completed.stdout),
                    {"public_anonymous": ("Allow", "public access")},
                )

    def test_invalid_rule_files_are_rejected(self) -> None:
        cases = [
            ("bad.json", "[{]", "JSON rule file"),
            (
                "missing_action.json",
                '[{"require_authentication": false}]',
                "missing required field 'action'",
            ),
            (
                "unknown_field.json",
                '[{"action": "x", "unknown": true}]',
                "unknown field 'unknown'",
            ),
            (
                "public_roles.json",
                '[{"action": "x", "require_authentication": false, "roles": ["admin"]}]',
                "public rule",
            ),
            (
                "duplicate.json",
                '[{"action": "x", "require_authentication": false},'
                ' {"action": "x", "require_authentication": false}]',
                "duplicate action 'x'",
            ),
            ("missing_clause.txt", "health.check\n", "line 1"),
            ("unknown_clause.txt", "health.check role:maybe admin\n", "line 1"),
            (
                "duplicate.txt",
                "health.check public\nhealth.check authenticated\n",
                "duplicate action 'health.check'",
            ),
            ("rules.conf", "health.check public\n", "unsupported rule file extension"),
        ]
        for file_name, content, expected_fragment in cases:
            with self.subTest(file=file_name):
                rule_file = self._write_rule_file(file_name, content)
                completed = self.run_example(
                    "--rules", str(rule_file), "--case", "public_anonymous"
                )
                self.assertNotEqual(completed.returncode, 0)
                output = ANSI_RE.sub("", completed.stdout + completed.stderr)
                self.assertIn("ACL_ERROR", output)
                self.assertIn(expected_fragment, output)
                self.assertEqual(parse_results(completed.stdout), {})

    def test_missing_rule_file_is_reported(self) -> None:
        completed = self.run_example(
            "--rules", "no_such_rules.json", "--case", "public_anonymous"
        )
        self.assertNotEqual(completed.returncode, 0)
        output = ANSI_RE.sub("", completed.stdout + completed.stderr)
        self.assertIn("ACL_ERROR", output)
        self.assertIn("no_such_rules.json", output)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ACL example 黑盒测试")
    parser.add_argument("--exe", help="acl_example 可执行文件路径")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出每个测试用例的详细过程")
    args = parser.parse_args(argv)

    try:
        example_path = resolve_example(args.exe)
    except FileNotFoundError as error:
        print(str(error), file=sys.stderr)
        return 2
    if example_path is None:
        print(
            "未找到 acl_example；请先构建项目，或用 --exe 指定路径（也可设置 ACL_EXAMPLE 环境变量）。",
            file=sys.stderr,
        )
        return 2

    AclExampleTests.example_path = example_path
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AclExampleTests)
    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
