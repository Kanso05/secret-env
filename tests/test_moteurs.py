"""Les moteurs respectent le même contrat, avec de vraies clés."""

import sys
from types import ModuleType

import pytest
from conftest import PASSPHRASE

from ssh_secret_env.composition import creer_moteur
from ssh_secret_env.domaine.modele import ErreurSecret, PassphraseRequise

PP = PASSPHRASE.encode()


@pytest.fixture
def m(moteur):
    return creer_moteur(moteur)


@pytest.mark.parametrize("type_cle", ["ed25519", "rsa", "rsa_pem"])
def test_aller_retour_avec_passphrase(m, cles, type_cle):
    chiffre = m.chiffrer(b"secret", cles[type_cle].publique)
    assert b"secret" not in chiffre
    assert m.dechiffrer(chiffre, cles[type_cle].privee, PP) == b"secret"


def test_cle_sans_passphrase(m, cles):
    chiffre = m.chiffrer(b"secret", cles["libre"].publique)
    assert m.dechiffrer(chiffre, cles["libre"].privee, None) == b"secret"


def test_chiffrement_non_deterministe(m, cles):
    assert m.chiffrer(b"x", cles["libre"].publique) != m.chiffrer(b"x", cles["libre"].publique)


@pytest.mark.parametrize("type_cle", ["ed25519", "rsa_pem"])
def test_passphrase_requise_puis_incorrecte(m, cles, type_cle):
    chiffre = m.chiffrer(b"secret", cles[type_cle].publique)
    with pytest.raises(PassphraseRequise):
        m.dechiffrer(chiffre, cles[type_cle].privee, None)
    with pytest.raises(ErreurSecret, match="passphrase incorrecte"):
        m.dechiffrer(chiffre, cles[type_cle].privee, b"non")


def test_mauvaise_cle_ou_texte_altere(m, cles):
    chiffre = m.chiffrer(b"secret", cles["ed25519"].publique)
    altere = chiffre[:-1] + bytes([chiffre[-1] ^ 1])
    for texte, cle, passphrase in (
        (chiffre, "libre", None),
        (altere, "ed25519", PP),
        (chiffre[:50], "ed25519", PP),
        (b"autre chose", "ed25519", PP),
    ):
        with pytest.raises(ErreurSecret, match="déchiffrement impossible"):
            m.dechiffrer(texte, cles[cle].privee, passphrase)


def test_cle_publique_refusee(m, cles, tmp_path):
    vide = tmp_path / "vide.pub"
    vide.touch()
    tronquee = tmp_path / "tronquee.pub"
    tronquee.write_bytes(cles["ed25519"].publique.read_bytes()[:40])
    for chemin in (cles["ecdsa"].publique, cles["ed25519"].privee, vide, tronquee):
        with pytest.raises(ErreurSecret, match="clé publique"):
            m.chiffrer(b"secret", chemin)


def test_cle_privee_refusee(m, cles):
    chiffre = m.chiffrer(b"secret", cles["libre"].publique)
    for chemin, passphrase in ((cles["ecdsa"].privee, PP), (cles["libre"].publique, None)):
        with pytest.raises(ErreurSecret):
            m.dechiffrer(chiffre, chemin, passphrase)


def test_cle_absente(m, cles, tmp_path):
    with pytest.raises(FileNotFoundError):
        m.chiffrer(b"secret", tmp_path / "absente.pub")
    with pytest.raises(FileNotFoundError):
        m.dechiffrer(m.chiffrer(b"s", cles["libre"].publique), tmp_path / "absente", None)


def test_moteur_inconnu():
    with pytest.raises(ValueError, match="moteur inconnu"):
        creer_moteur("autre")


@pytest.mark.parametrize(
    ("module", "message"),
    [
        (None, r"pip install 'ssh-secret-env\[pyage\]'"),  # pyage n'est pas installé
        (ModuleType("age.file"), "inutilisable"),  # pyage est installé, mais son import échoue
    ],
)
def test_pyage_indisponible(monkeypatch, module, message):
    monkeypatch.delitem(
        sys.modules, "ssh_secret_env.adaptateurs.sortants.moteur_pyage", raising=False
    )
    monkeypatch.setitem(sys.modules, "age.file", module)
    with pytest.raises(ErreurSecret, match=message):
        creer_moteur("pyage")
