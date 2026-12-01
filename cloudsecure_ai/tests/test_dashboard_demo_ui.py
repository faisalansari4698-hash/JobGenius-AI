from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).parents[1] / "cloudsecure_ai" / "app.py"


def test_dashboard_offline_demo_runs_without_azure_scan() -> None:
    app = AppTest.from_file(str(APP_PATH)).run()

    assert not app.exception
    assert app.radio[0].value == "Offline demo"
    assert app.button[0].label == "Load offline demo"

    app.button[0].click().run()

    assert not app.exception
    assert any("DEMO DATA" in element.value for element in app.warning)
    assert any("synthetic sample findings" in element.value for element in app.success)
    assert any(button.label == "Download PDF assessment" for button in app.get("download_button"))
