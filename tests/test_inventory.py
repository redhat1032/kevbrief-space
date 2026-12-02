from kevbrief.inventory import SAMPLE_PATH, components_to_csv, parse_inventory, read_inventory

YAML = """
schema: kevbrief-space/inventory/v1
components:
  - name: OpenC3 COSMOS
    version: "6.6.0"
    ecosystem: RubyGems
    package: openc3
    role: ground-framework
    notes: command and telemetry
  - name: GNU Radio
    version: "v3.10.12.0"
    ecosystem: GIT
    package: github.com/gnuradio/gnuradio
    cpe: "cpe:2.3:a:gnuradio:gnuradio:3.10.12.0:*:*:*:*:*:*:*"
    role: ground-station
"""


def test_yaml_and_csv_round_trip():
    components, errors = parse_inventory(YAML, "yaml")
    assert errors == []
    assert [c["name"] for c in components] == ["OpenC3 COSMOS", "GNU Radio"]
    again, errors = parse_inventory(components_to_csv(components), "csv")
    assert errors == []
    assert again == components


def test_version_must_be_quoted_text():
    text = "components:\n  - {name: Yamcs, version: 5.10, ecosystem: Maven, package: org.yamcs:yamcs-core}\n"
    components, errors = parse_inventory(text, "yaml")
    assert components == []
    assert "quoted" in errors[0]


def test_package_or_cpe_is_required_and_columns_are_known():
    missing, errors = parse_inventory("components:\n  - {name: cFS, version: '7.0.1'}\n", "yaml")
    assert missing == [] and "package" in errors[0]
    unknown, errors = parse_inventory(
        "components:\n  - {name: cFS, version: '7.0.1', ecosystem: GIT, package: github.com/nasa/cFS, orbit: leo}\n",
        "yaml")
    assert unknown == [] and "unknown columns" in errors[0]


def test_git_package_and_cpe_shape():
    bad_git, errors = parse_inventory(
        "components:\n  - {name: cFS, version: v7, ecosystem: GIT, package: nasa/cFS}\n", "yaml")
    assert bad_git == [] and "github.com/owner/repo" in errors[0]
    bad_cpe, errors = parse_inventory(
        "components:\n  - {name: Radio, version: '1', cpe: cpe:2.3:a:gnuradio:gnuradio}\n", "yaml")
    assert bad_cpe == [] and "CPE 2.3" in errors[0]


def test_exposure_flags_default_false_and_reject_garbage():
    text = """
components:
  - name: OpenC3 COSMOS
    version: "6.6.0"
    ecosystem: RubyGems
    package: openc3
    command_path: true
    internet_facing: false
  - name: Traefik
    version: "3.3.5"
    ecosystem: Go
    package: github.com/traefik/traefik/v3
    internet_facing: yes
"""
    components, errors = parse_inventory(text, "yaml")
    assert errors == []
    by_name = {c["name"]: c for c in components}
    assert by_name["OpenC3 COSMOS"]["command_path"] == "true"
    assert by_name["OpenC3 COSMOS"]["internet_facing"] == "false"
    assert by_name["Traefik"]["internet_facing"] == "true"
    assert by_name["Traefik"]["command_path"] == "false"
    bad, errors = parse_inventory(
        "components:\n  - {name: Redis, version: '7.2.7', ecosystem: GIT, package: github.com/redis/redis, command_path: maybe}\n",
        "yaml")
    assert bad == [] and "true or false" in errors[0]


def test_a_broken_document_is_an_error_the_page_can_show():
    components, errors = read_inventory("components: [\n", "yaml")
    assert components == []
    assert errors and "YAML" in errors[0]
    components, errors = read_inventory("name\nonly\n", "csv")
    assert components == []
    assert "version" in errors[0]


def test_sample_inventory_covers_the_ground_segment_and_matches_its_csv():
    yaml_components, yaml_errors = parse_inventory(SAMPLE_PATH.read_text(encoding="utf-8"), "yaml")
    csv_path = SAMPLE_PATH.with_suffix(".csv")
    csv_components, csv_errors = parse_inventory(csv_path.read_text(encoding="utf-8"), "csv")
    assert yaml_errors == [] and csv_errors == []
    assert yaml_components == csv_components
    names = [c["name"] for c in yaml_components]
    for required in ("OpenC3 COSMOS", "Yamcs", "NASA cFS", "F Prime", "GNU Radio", "Redis", "MinIO", "Traefik"):
        assert required in names
    roles = {c["role"] for c in yaml_components}
    assert {"ground-framework", "flight-software", "ground-station"} <= roles
    by_name = {c["name"]: c for c in yaml_components}
    for command_path in ("OpenC3 COSMOS", "Yamcs", "NASA cFS", "F Prime"):
        assert by_name[command_path]["command_path"] == "true"
        assert by_name[command_path]["internet_facing"] == "false"
    assert by_name["Traefik"]["internet_facing"] == "true"
    assert by_name["Traefik"]["command_path"] == "false"
    for internal in ("Redis", "MinIO", "GNU Radio"):
        assert by_name[internal]["command_path"] == "false"
        assert by_name[internal]["internet_facing"] == "false"
