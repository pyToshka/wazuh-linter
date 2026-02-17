"""
Constants for Wazuh decoder linting.

Based on official Wazuh documentation:
  https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html
  https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html
"""

from __future__ import annotations

import re
from enum import Enum


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    def __str__(self) -> str:
        return self.value


class ApiTestStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"

    def __str__(self) -> str:
        return self.value


# Valid child elements inside a <decoder> block
# Ref: decoders.html#options
VALID_DECODER_ELEMENTS: frozenset[str] = frozenset(
    {
        "parent",
        "prematch",
        "program_name",
        "regex",
        "order",
        "fts",
        "ftscomment",
        "plugin_decoder",
        "accumulate",
        "type",
        "json_null_field",
        "json_array_structure",
        "var",
        "use_own_name",
        "match",
        "description",
    }
)

# Static order fields (built-in)
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#order
STATIC_ORDER_FIELDS: frozenset[str] = frozenset(
    {
        "srcuser",
        "dstuser",
        "user",
        "srcip",
        "dstip",
        "srcport",
        "dstport",
        "protocol",
        "system_name",
        "id",
        "url",
        "action",
        "status",
        "data",
        "extra_data",
    }
)

# Valid <type> values
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#decoders-type
VALID_DECODER_TYPES: frozenset[str] = frozenset(
    {
        "firewall",
        "ids",
        "web-log",
        "syslog",
        "squid",
        "windows",
        "host-information",
        "ossec",
    }
)

# Valid offset attribute values per element
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#prematch
VALID_OFFSETS_PREMATCH: frozenset[str] = frozenset({"after_regex", "after_parent"})
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#prematch
VALID_OFFSETS_REGEX: frozenset[str] = frozenset({"after_regex", "after_parent", "after_prematch"})
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#plugin-decoder
VALID_OFFSETS_PLUGIN: frozenset[str] = frozenset({"after_parent", "after_prematch"})

# Known plugin decoders
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#plugin-decoder
KNOWN_PLUGIN_DECODERS: frozenset[str] = frozenset(
    {
        "JSON_Decoder",
        "OSSECAlert_Decoder",
        "PF_Decoder",
        "SymantecWS_Decoder",
        "SonicWall_Decoder",
    }
)

# Valid regex type= attributes
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#program-name
#      prematch: osregex (default), pcre2
#      regex: osregex (default), pcre2
#      program_name: osmatch (default), osregex, pcre2
VALID_REGEX_TYPES: frozenset[str] = frozenset({"osregex", "pcre2", "osmatch"})
# Valid json_null_field values
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#json-null-field
VALID_JSON_NULL_FIELD: frozenset[str] = frozenset({"string", "discard"})

# Valid json_array_structure values
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#json-array-structure
VALID_JSON_ARRAY_STRUCTURE: frozenset[str] = frozenset({"array", "csv"})

# Dynamic field name: Any string not included in the previous list.
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#order
DYNAMIC_FIELD_PATTERN: re.Pattern[str] = re.compile(r"^\w[\w.\- ]*$", re.ASCII)

# Valid FTS fields
# Ref: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html#fts
VALID_FTS_FIELDS: frozenset[str] = STATIC_ORDER_FIELDS | frozenset({"location", "name"})
