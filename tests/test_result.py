from netsnoop.core.result import Result


def test_result_to_dict_contains_fields():
    result = Result(status="ok", target="example")
    result.details["value"] = 1
    payload = result.to_dict()

    assert payload["status"] == "ok"
    assert payload["target"] == "example"
    assert payload["details"]["value"] == 1
    assert "timestamp" in payload
