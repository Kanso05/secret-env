"""Le cœur, testé avec des adaptateurs factices."""

from pathlib import Path

import pytest

from ssh_secret_env.application.services import ServiceSecret, ServiceVariable
from ssh_secret_env.domaine.modele import ErreurSecret, NomVariable, PassphraseRequise

CLE = Path("inutilisee")


class MoteurFactice:
    def __init__(self, protegee: bool = False) -> None:
        self.protegee = protegee

    def chiffrer(self, clair, cle_publique):
        return clair[::-1]

    def dechiffrer(self, chiffre, cle_privee, passphrase):
        if self.protegee and passphrase is None:
            raise PassphraseRequise
        return chiffre[::-1]


class PassphraseFactice:
    demandes = 0

    def obtenir(self):
        self.demandes += 1
        return b"passphrase"


class EnvironnementFactice(dict):
    def definir(self, nom, valeur):
        self[nom.valeur] = valeur


@pytest.mark.parametrize("protegee", [False, True])
def test_aller_retour_et_passphrase_demandee_au_besoin(protegee):
    passphrase = PassphraseFactice()
    service = ServiceSecret(MoteurFactice(protegee), passphrase)

    valeur = service.chiffrer("été\n2 lignes", CLE)

    assert "\n" not in valeur
    assert service.dechiffrer(valeur, CLE) == "été\n2 lignes"
    assert passphrase.demandes == int(protegee)


def test_variable_alimentee_seulement_en_cas_de_succes():
    env = EnvironnementFactice()
    service = ServiceVariable(ServiceSecret(MoteurFactice(), PassphraseFactice()), env)

    service.chiffrer(NomVariable("MDP"), "secret", CLE)
    service.dechiffrer(NomVariable("CLAIR"), env["MDP"], CLE)
    with pytest.raises(ErreurSecret):
        service.dechiffrer(NomVariable("CLAIR"), "pas du base64 !", CLE)

    assert env["CLAIR"] == "secret"


@pytest.mark.parametrize("nom", ["", "1X", "A-B", "A B", "A;id", "A=1", "A\n", "É"])
def test_nom_invalide(nom):
    with pytest.raises(ErreurSecret, match="nom de variable invalide"):
        NomVariable(nom)


@pytest.mark.parametrize("texte", ["", "a\0b", "\udce9"])
def test_texte_clair_refuse(texte):
    with pytest.raises(ErreurSecret):
        ServiceSecret(MoteurFactice(), PassphraseFactice()).chiffrer(texte, CLE)


@pytest.mark.parametrize("texte", ["", "pas du base64 !", "é", "/w=="])
def test_texte_chiffre_refuse(texte):
    with pytest.raises(ErreurSecret):
        ServiceSecret(MoteurFactice(), PassphraseFactice()).dechiffrer(texte, CLE)
