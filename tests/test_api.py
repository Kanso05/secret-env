"""API publique de la librairie."""

import base64

import pyrage
import pytest
from conftest import PASSPHRASE

import ssh_secret_env
from ssh_secret_env import ErreurSecret, PassphraseRequise, chiffrer, dechiffrer
from ssh_secret_env.composition import creer_moteur


def test_noms_exportes():
    assert set(ssh_secret_env.__all__) == {
        "ErreurSecret",
        "PassphraseRequise",
        "chiffrer",
        "dechiffrer",
    }


def test_moteur_par_defaut(cles):
    """Contrat public : en changer rendrait illisibles les valeurs déjà chiffrées."""
    valeur = chiffrer("secret", cles["libre"].publique)
    assert dechiffrer(valeur, cles["libre"].privee, moteur="pyrage") == "secret"
    with pytest.raises(ErreurSecret, match="autre moteur"):
        dechiffrer(valeur, cles["libre"].privee, moteur="pyage")


@pytest.mark.parametrize("type_cle", ["ed25519", "rsa"])
def test_aller_retour(cles, moteur, type_cle):
    valeur = chiffrer("été 🔑\n2e ligne", cles[type_cle].publique, moteur=moteur)
    assert valeur.isascii()
    assert "\n" not in valeur
    clair = dechiffrer(valeur, cles[type_cle].privee, passphrase=PASSPHRASE, moteur=moteur)
    assert clair == "été 🔑\n2e ligne"


def test_passphrase_absente_ou_incorrecte(cles, moteur):
    valeur = chiffrer("secret", cles["ed25519"].publique, moteur=moteur)
    with pytest.raises(PassphraseRequise):
        dechiffrer(valeur, cles["ed25519"].privee, moteur=moteur)
    with pytest.raises(ErreurSecret, match="passphrase incorrecte"):
        dechiffrer(valeur, cles["ed25519"].privee, passphrase="non", moteur=moteur)


def test_chemin_en_texte_avec_tilde(cles, moteur, monkeypatch):
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(cles["libre"].privee.parent))
    valeur = chiffrer("secret", "~/libre.pub", moteur=moteur)
    assert dechiffrer(valeur, "~/libre", moteur=moteur) == "secret"


def test_contenu_binaire_refuse(cles, moteur):
    binaire = creer_moteur(moteur).chiffrer(b"\xff\xfe", cles["libre"].publique)
    with pytest.raises(ErreurSecret, match="UTF-8"):
        dechiffrer(base64.b64encode(binaire).decode(), cles["libre"].privee, moteur=moteur)


def test_format_blinde_accepte(cles):
    destinataire = pyrage.ssh.Recipient.from_str(cles["libre"].publique.read_text())
    blinde = pyrage.encrypt(b"secret", [destinataire], armored=True).decode()
    assert blinde.startswith("-----BEGIN AGE ENCRYPTED FILE-----")
    assert dechiffrer(blinde, cles["libre"].privee) == "secret"
