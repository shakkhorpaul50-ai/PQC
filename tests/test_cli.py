from __future__ import annotations

from pathlib import Path

from pqseal.cli import main
from pqseal.keys import generate_signer_keypair


def test_cli_end_to_end(tmp_path: Path, capsys) -> None:
    keys = tmp_path / "keys"
    keyfile = tmp_path / "alice.pqsealkey"
    imported = tmp_path / "alice"
    source = tmp_path / "input.txt"
    source.write_bytes(b"cli end to end\n" * 20)
    bundle = tmp_path / "share.pqseal"
    restored = tmp_path / "restored.txt"

    assert main(["keygen", "--out", str(keys)]) == 0
    assert main(["keyexport", "--from", str(keys), "--out", str(keyfile)]) == 0
    assert main(["keyimport", str(keyfile), "--out", str(imported)]) == 0
    assert main(["fingerprint", str(imported)]) == 0
    assert (
        main(
            [
                "encrypt",
                str(source),
                "--to",
                str(imported),
                "--out",
                str(bundle),
                "--chunk-size",
                "13",
            ]
        )
        == 0
    )
    assert main(["inspect", str(bundle), "--json"]) == 0
    assert main(["decrypt", str(bundle), "--identity", str(keys), "--out", str(restored)]) == 0
    assert restored.read_bytes() == source.read_bytes()
    output = capsys.readouterr().out
    assert "bundle:" in output
    assert "output:" in output


def test_cli_encrypt_refuses_tampered_public_key(tmp_path: Path, capsys) -> None:
    keys = tmp_path / "keys"
    source = tmp_path / "input.txt"
    source.write_bytes(b"data")
    bundle = tmp_path / "share.pqseal"
    assert main(["keygen", "--out", str(keys)]) == 0

    public = keys / "mlkem768.pub"
    data = bytearray(public.read_bytes())
    data[0] ^= 1
    public.write_bytes(data)

    assert (
        main(
            [
                "encrypt",
                str(source),
                "--to",
                str(keys),
                "--out",
                str(bundle),
            ]
        )
        == 1
    )
    assert not bundle.exists()
    assert "fingerprint" in capsys.readouterr().err


def test_cli_decrypt_error_returns_one(tmp_path: Path, capsys) -> None:
    keys = tmp_path / "keys"
    other = tmp_path / "other"
    source = tmp_path / "input.txt"
    source.write_bytes(b"data")
    bundle = tmp_path / "share.pqseal"
    assert main(["keygen", "--out", str(keys)]) == 0
    assert main(["keygen", "--out", str(other)]) == 0
    assert (
        main(
            [
                "encrypt",
                str(source),
                "--to",
                str(keys),
                "--out",
                str(bundle),
            ]
        )
        == 0
    )
    assert (
        main(["decrypt", str(bundle), "--identity", str(other), "--out", str(tmp_path / "x")]) == 1
    )
    assert "error:" in capsys.readouterr().err


def test_cli_expect_fingerprint_pins_recipient(tmp_path: Path, capsys) -> None:
    keys = tmp_path / "keys"
    source = tmp_path / "input.txt"
    source.write_bytes(b"data")
    assert main(["keygen", "--out", str(keys)]) == 0
    args = [
        "encrypt",
        str(source),
        "--to",
        str(keys),
        "--out",
        str(tmp_path / "share.pqseal"),
        "--expect-fingerprint",
        "0" * 64,
    ]
    assert main(args) == 1
    assert "fingerprint" in capsys.readouterr().err


def test_cli_signer_accepts_dir_and_seed_file(tmp_path: Path, capsys) -> None:
    keys = tmp_path / "keys"
    signer_dir = tmp_path / "signer"
    source = tmp_path / "input.txt"
    source.write_bytes(b"data")
    assert main(["keygen", "--out", str(keys)]) == 0
    generate_signer_keypair(signer_dir)

    # Passing the signer directory works.
    assert main(["signer", "--out", str(signer_dir), "--force"]) == 0

    bundle = tmp_path / "by_dir.pqseal"
    assert (
        main(
            [
                "encrypt",
                str(source),
                "--to",
                str(keys),
                "--out",
                str(bundle),
                "--signer",
                str(signer_dir),
            ]
        )
        == 0
    )

    # Passing the seed *file* auto-resolves to its parent directory.
    bundle2 = tmp_path / "by_seed.pqseal"
    assert (
        main(
            [
                "encrypt",
                str(source),
                "--to",
                str(keys),
                "--out",
                str(bundle2),
                "--signer",
                str(signer_dir / "ed25519.signer.sk"),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "signed: Ed25519 (persistent signer" in out


def test_cli_expect_signer_fingerprint_accepts_pub_file(tmp_path: Path, capsys) -> None:
    keys = tmp_path / "keys"
    signer_dir = tmp_path / "signer"
    source = tmp_path / "input.txt"
    source.write_bytes(b"data")
    assert main(["keygen", "--out", str(keys)]) == 0
    generate_signer_keypair(signer_dir)

    bundle = tmp_path / "share.pqseal"
    assert (
        main(
            [
                "encrypt",
                str(source),
                "--to",
                str(keys),
                "--out",
                str(bundle),
                "--signer",
                str(signer_dir),
            ]
        )
        == 0
    )

    # Pin by pointing at the .pub file — should succeed.
    out = tmp_path / "restored.txt"
    assert (
        main(
            [
                "decrypt",
                str(bundle),
                "--identity",
                str(keys),
                "--out",
                str(out),
                "--expect-signer-fingerprint",
                str(signer_dir / "ed25519.signer.pub"),
            ]
        )
        == 0
    )
    assert "signer fingerprint pin: MATCHED" in capsys.readouterr().out

    # Wrong signer should fail closed.
    other = tmp_path / "other_signer"
    generate_signer_keypair(other)
    assert (
        main(
            [
                "decrypt",
                str(bundle),
                "--identity",
                str(keys),
                "--out",
                str(tmp_path / "restored2.txt"),
                "--expect-signer-fingerprint",
                str(other / "ed25519.signer.pub"),
            ]
        )
        == 1
    )
    assert "signer fingerprint does not match" in capsys.readouterr().err


def test_menu_exit(monkeypatch, capsys) -> None:
    monkeypatch.setattr("builtins.input", lambda _prompt="": "9")
    assert main([]) == 0
    assert "Goodbye." in capsys.readouterr().out


def test_menu_keygen(tmp_path: Path, monkeypatch, capsys) -> None:
    keys = tmp_path / "keys"
    answers = iter(["1", str(keys), "9"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert main([]) == 0
    assert (keys / "mlkem768.pub").exists()
    assert (keys / "meta.json").exists()
    output = capsys.readouterr().out
    assert "Key generation complete." in output
    assert output.count("Generate keypairs") == 2
    assert "mlkem768.pub" not in output
    assert "private files are required" not in output


def test_menu_hides_fingerprint_output(tmp_path: Path, monkeypatch, capsys) -> None:
    keys = tmp_path / "keys"
    assert main(["keygen", "--out", str(keys)]) == 0
    capsys.readouterr()

    answers = iter(["4", str(keys), "9"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert main([]) == 0
    output = capsys.readouterr().out
    assert "Fingerprint verification complete." in output
    assert "combined:" not in output
    assert "mlkem768:" not in output


def test_menu_failure_returns_to_menu(tmp_path: Path, monkeypatch, capsys) -> None:
    answers = iter(
        [
            "2",  # Export .pqsealkey
            str(tmp_path / "missing"),  # Source key directory
            str(tmp_path / "output"),  # Output folder
            "alice.pqsealkey",  # Output filename
            "9",  # Exit
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert main([]) == 0
    output = capsys.readouterr().out
    assert "Key export failed:" in output
    assert "key directory does not exist" in output
    assert output.count("Export .pqsealkey") == 2


def test_cli_encrypt_to_folder(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    folder = tmp_path / "bundles"
    source = tmp_path / "input.txt"
    folder.mkdir()
    source.write_bytes(b"folder output\n" * 5)
    assert main(["keygen", "--out", str(keys)]) == 0
    assert main(["encrypt", str(source), "--to", str(keys), "--out", str(folder)]) == 0
    bundle = folder / "input.txt.pqseal"
    assert bundle.exists()
    restored = tmp_path / "restored.txt"
    assert main(["decrypt", str(bundle), "--identity", str(keys), "--out", str(restored)]) == 0
    assert restored.read_bytes() == source.read_bytes()


def test_menu_encrypt_to_folder(tmp_path: Path, monkeypatch, capsys) -> None:
    keys = tmp_path / "keys"
    folder = tmp_path / "bundles"
    source = tmp_path / "input.txt"
    folder.mkdir()
    source.write_bytes(b"menu encrypt\n")
    assert main(["keygen", "--out", str(keys)]) == 0
    capsys.readouterr()

    answers = iter(["6", str(source), str(keys), str(folder), "auto", "n", "9"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert main([]) == 0
    assert (folder / "input.txt.pqseal").exists()
    output = capsys.readouterr().out
    assert "Encryption complete (Ed25519 signed)." in output
    assert "bundle:" not in output


def test_menu_decrypt_to_folder(tmp_path: Path, monkeypatch, capsys) -> None:
    keys = tmp_path / "keys"
    folder = tmp_path / "restored"
    source = tmp_path / "input.txt"
    bundle = tmp_path / "share.pqseal"
    source.write_bytes(b"menu decrypt\n")
    assert main(["keygen", "--out", str(keys)]) == 0
    assert main(["encrypt", str(source), "--to", str(keys), "--out", str(bundle)]) == 0
    capsys.readouterr()

    answers = iter(["7", str(bundle), str(keys), str(folder), "n", "9"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert main([]) == 0
    assert (folder / "input.txt").read_bytes() == source.read_bytes()
    output = capsys.readouterr().out
    assert "Decryption complete (Ed25519 signature verified)." in output
    assert "output:" not in output
