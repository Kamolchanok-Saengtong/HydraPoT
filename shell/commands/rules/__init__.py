"""shell/commands/rules/ -- RuleCore's commands, one file per topic. See rulecore.py."""
from shell.commands.rules.paths import PathRules
from shell.commands.rules.file_info import FileInfoRules
from shell.commands.rules.file_edit import FileEditRules
from shell.commands.rules.system import SystemRules
from shell.commands.rules.installed import InstalledRules
from shell.commands.rules.identity import IdentityRules
from shell.commands.rules.network import NetworkRules
from shell.commands.rules.processes import ProcessRules
from shell.commands.rules.environment import EnvironmentRules

__all__ = ["PathRules", "FileInfoRules", "FileEditRules", "SystemRules", "InstalledRules", "IdentityRules", "NetworkRules", "ProcessRules", "EnvironmentRules"]
