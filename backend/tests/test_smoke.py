from app.main import main


def test_main_prints_health_message(capsys) -> None:
    main()
    captured = capsys.readouterr()
    assert captured.out == "OSINT Agent service: OK\n"
