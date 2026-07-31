from pathlib import Path


def test_signature_pin_workflow_reads_pin_from_signatures_module():
    workflow = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "signature-pin.yml"
    content = workflow.read_text(encoding="utf-8")

    assert "ai_skill_scanner/signatures.py" in content
    assert "open('scanner.py')" not in content
