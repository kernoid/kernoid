# SPDX-License-Identifier: AGPL-3.0-or-later
"""The part of scripts/saml-check.sh that speaks SAML: pysaml2 as a service and as an identity provider of kernoid's.

usage: saml-check.py PORT DIRECTORY   (with key.pem and certificate.pem of the counterpart in DIRECTORY)
"""

import base64
import functools
import html
import http.server
import os
import re
import shutil
import socket
import sys
import threading
import time
from urllib.parse import parse_qs, urljoin, urlsplit

import requests
import saml2.entity
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, BINDING_SOAP, soap
from saml2.authn_context import PASSWORDPROTECTEDTRANSPORT
from saml2.client import Saml2Client
from saml2.config import IdPConfig, SPConfig
from saml2.metadata import entity_descriptor
from saml2.saml import NAME_FORMAT_URI, NAMEID_FORMAT_PERSISTENT, NameID
from saml2.server import Server
from saml2.sigver import pre_encryption_part
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

PORT, WORK = int(sys.argv[1]), sys.argv[2]
KERNOID = f"http://saml.localhost:{PORT}"
OTHER = f"http://127.0.0.1:{PORT + 1}"
SERVICE, PROVIDER = f"{OTHER}/service", f"{OTHER}/provider"
MAIL = "urn:oid:0.9.2342.19200300.100.1.3"
# pysaml2 signs with SHA-1 unless told otherwise, which kernoid refuses.
SHA256 = {"signing_algorithm": SIG_RSA_SHA256, "digest_algorithm": DIGEST_SHA256}
COMMON = {
    "xmlsec_binary": shutil.which("xmlsec1"),
    "key_file": f"{WORK}/key.pem",
    "cert_file": f"{WORK}/certificate.pem",
    "encryption_keypairs": [{"key_file": f"{WORK}/key.pem", "cert_file": f"{WORK}/certificate.pem"}],
    "allow_unknown_attributes": True,
}

# Names below localhost are this machine, whatever its resolver says.
resolve = socket.getaddrinfo
socket.getaddrinfo = lambda host, *rest, **named: resolve(
    "127.0.0.1" if isinstance(host, str) and host.endswith(".localhost") else host, *rest, **named
)

# pysaml2 writes what is in a SOAP envelope anew, with other prefixes, before it checks the signature – which no signature
# but its own survives. Here it gets the element as it came.
soap.parse_soap_enveloped_saml_logout_request = lambda text: re.search(
    r"<samlp:LogoutRequest .*</samlp:LogoutRequest>", text, re.DOTALL
)[0].encode()

# It encrypts with Triple DES, which kernoid refuses; it leaves no choice but this.
saml2.entity.pre_encryption_part = functools.partial(pre_encryption_part, msg_enc="http://www.w3.org/2009/xmlenc11#aes256-gcm")


def said(what):
    print(f"ok  {what}", flush=True)


def check(condition, what):
    if not condition:
        raise SystemExit(f"FAILED: {what}")


class Browser:
    """Goes where kernoid sends it, up to the counterpart: what arrives there is given back, not sent."""

    def __init__(self):
        self.http = requests.Session()
        self.http.trust_env = False

    def go(self, url, data=None):
        for _ in range(10):
            if not url.startswith(KERNOID):
                query = {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}
                return {"url": url.split("?")[0], "binding": BINDING_HTTP_REDIRECT, "fields": query, "data": data}
            answer = self.http.request("POST" if data else "GET", url, data=data, allow_redirects=False)
            check(answer.status_code < 400, f"{url}: {answer.status_code} {answer.text[:600]}")
            data = None
            if "location" in answer.headers:
                url = urljoin(url, answer.headers["location"])
                if urlsplit(url).path.startswith("/login"):
                    return {"url": url, "login": True}
                continue
            form = re.search(r'<form[^>]*action="([^"]*)"', answer.text)
            if form and "SAML" in answer.text:
                fields = re.findall(r'<input[^>]*name="([^"]*)"[^>]*value="([^"]*)"', answer.text)
                fields = {html.unescape(name): html.unescape(value) for name, value in fields}
                return {"url": html.unescape(form[1]), "binding": BINDING_HTTP_POST, "fields": fields}
            frames = re.findall(r'<iframe[^>]*src="([^"]*)"', answer.text)
            return {"url": url, "frames": [html.unescape(frame) for frame in frames], "page": answer.text}
        raise SystemExit("FAILED: too many redirects")

    def send(self, http_args):
        """A message as pysaml2 hands it over: an address, or a form."""
        location = dict(http_args["headers"]).get("Location")
        if location:
            return self.go(location)
        page = "".join(http_args["data"]) if isinstance(http_args["data"], list) else http_args["data"]
        action = re.search(r'action="([^"]*)"', page)[1]
        fields = re.findall(r'name="([^"]*)" value="([^"]*)"', page)
        return self.go(html.unescape(action), {name: html.unescape(value) for name, value in fields})

    def api(self, method, path, body=None, token=None):
        headers = {"authorization": f"Bearer {token}"} if token else {}
        answer = self.http.request(method, KERNOID + path, json=body, headers=headers)
        check(answer.status_code < 400, f"{method} {path}: {answer.status_code} {answer.text}")
        return answer.json() if answer.content else None

    def log_in(self):
        login = {"address": "alice@firma.test", "password": os.environ["KERNOID_TEST_PASSWORD"]}
        return self.api("POST", "/v1/sessions", login)["token"]

    def finish(self, arrived, token):
        """What the login UI does once the person is logged in."""
        check(arrived.get("login"), f"the login UI was expected: {arrived}")
        request = parse_qs(urlsplit(arrived["url"]).query)["authRequest"][0]
        # The service is on this machine: kernoid wants the person's word, as for programs on their device.
        return self.go(self.api("POST", f"/v1/auth-requests/{request}", {"confirmed": True}, token)["callback_url"])


class Soap(http.server.BaseHTTPRequestHandler):
    """The counterpart's address without a browser: it keeps what arrives and answers with pysaml2."""

    received, entity, told = [], None, 0

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"])).decode()
        request = Soap.entity.parse_logout_request(body, BINDING_SOAP)
        Soap.received.append(request.message)
        response = Soap.entity.create_logout_response(request.message, [BINDING_SOAP], sign=True)
        response = re.sub(r"^<\?xml[^>]*>\s*", "", str(response))
        answer = f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>{response}</s:Body></s:Envelope>'.encode()
        self.send_response(200)
        self.send_header("content-type", "text/xml")
        self.send_header("content-length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_):
        pass


def heard():
    """The request that came – once kernoid has taken the answer: its log says so, and that nothing failed."""
    Soap.told += 1
    for _ in range(300):
        with open(f"{WORK}/server.log", encoding="utf-8") as file:
            log = [line for line in file if "SAML logout" in line]
        check(all("failed=0" in line for line in log), f"kernoid takes the answer: {log}")
        if len(log) == Soap.told:
            check(len(Soap.received) == 1, f"one request: {Soap.received}")
            return Soap.received.pop()
        time.sleep(0.1)
    raise SystemExit("FAILED: no LogoutRequest by SOAP")


def as_identity_provider(admin):
    """kernoid logs people in to a service that is pysaml2."""
    token = admin.log_in()
    idp = admin.api("GET", "/v1/saml-idp", token=token)
    published = requests.get(idp["entity_id"].replace("saml.localhost", "127.0.0.1"), headers={"host": f"saml.localhost:{PORT}"})
    check(published.text == idp["metadata"], "the metadata at the entity ID")
    acs = f"{SERVICE}/acs"
    config = SPConfig().load({
        **COMMON,
        "entityid": SERVICE,
        "service": {"sp": {
            **SHA256,
            "endpoints": {
                "assertion_consumer_service": [(acs, BINDING_HTTP_POST)],
                "single_logout_service": [
                    (f"{SERVICE}/slo", BINDING_HTTP_REDIRECT), (f"{SERVICE}/slo", BINDING_HTTP_POST), (f"{OTHER}/soap", BINDING_SOAP),
                ],
            },
            "authn_requests_signed": True, "want_response_signed": True, "want_assertions_signed": True,
            "logout_requests_signed": True, "logout_responses_signed": True, "allow_unsolicited": False,
        }},
        "metadata": {"inline": [idp["metadata"]]},
    })
    service = Saml2Client(config=config)
    settings = admin.api("POST", "/v1/saml-idp/read-metadata", {"metadata": str(entity_descriptor(config))}, token)
    check(settings["encryption_certificate"] and settings["slo_soap_url"], f"what the metadata says: {settings}")
    settings.update(require_signed_requests=True, idp_initiated=True, default_relay_state="/home")
    # Where both are set, SOAP is used: first the browser's way alone.
    soap_url, settings["slo_soap_url"] = settings["slo_soap_url"], None
    project = admin.api("POST", "/v1/projects", {"name": "SAML"}, token)["id"]
    new = {"project": project, "name": "pysaml2", "kind": "saml", "saml": settings}
    application = admin.api("POST", "/v1/applications", new, token)["id"]
    said("kernoid takes in pysaml2's metadata, and pysaml2 kernoid's")

    def login(binding, browser):
        session = browser.log_in()
        request, http_args = service.prepare_for_authenticate(entityid=idp["entity_id"], relay_state="r&<1>", binding=binding)
        arrived = browser.finish(browser.send(http_args), session)
        check(arrived["url"] == acs and arrived["fields"]["RelayState"] == "r&<1>", f"the answer's address: {arrived}")
        raw = base64.b64decode(arrived["fields"]["SAMLResponse"]).decode()
        check("EncryptedAssertion" in raw and "alice" not in raw, "the assertion is encrypted")
        answer = service.parse_authn_request_response(arrived["fields"]["SAMLResponse"], BINDING_HTTP_POST, {request: "/"})
        identity = answer.get_identity()
        check("alice@firma.test" in str(identity) and "Alice Muster" in str(identity), f"the attributes: {identity}")
        check(answer.name_id.format == NAMEID_FORMAT_PERSISTENT, f"the identifier: {answer.name_id}")
        return answer, session

    names = set()
    for binding in (BINDING_HTTP_REDIRECT, BINDING_HTTP_POST):
        browser = Browser()
        answer, session = login(binding, browser)
        names.add(answer.name_id.text)
        said(f"a login, signed and encrypted, request by {binding.rsplit(':')[-1]}")
        # The service logs out.
        slo = {BINDING_HTTP_REDIRECT: "redirect", BINDING_HTTP_POST: "post"}
        settings["slo_binding"] = slo[binding]
        admin.api("PATCH", f"/v1/applications/{application}", {"saml": settings}, token)
        index = answer.session_info()["session_index"]
        number, request = service.create_logout_request(
            idp["slo_url"], idp["entity_id"], name_id=answer.name_id, session_indexes=[index], sign=binding == BINDING_HTTP_POST
        )
        http_args = service.apply_binding(binding, str(request), idp["slo_url"], "back", sign=True)
        arrived = browser.send(http_args)
        check(arrived["url"] == f"{SERVICE}/slo" and arrived["binding"] == binding, f"the logout's answer: {arrived}")
        response = service.parse_logout_request_response(arrived["fields"]["SAMLResponse"], binding)
        check(response.response.in_response_to == number and response.status_ok(), "the logout succeeded")
        gone = browser.http.get(f"{KERNOID}/v1/sessions/current", headers={"authorization": f"Bearer {session}"})
        check(gone.status_code == 401, "the session ended")
        said(f"logout begun by the service, by {binding.rsplit(':')[-1]}")

        # kernoid logs out: it asks the service in a frame.
        answer, session = login(binding, browser)
        page = browser.go(browser.api("POST", "/v1/sessions/current/logout", token=session)["redirect"])
        check(len(page["frames"]) == 1, f"one frame for the service: {page}")
        asked = browser.go(urljoin(KERNOID, page["frames"][0]))
        check(asked["url"] == f"{SERVICE}/slo" and asked["binding"] == binding, f"the logout request: {asked}")
        fields = asked["fields"]
        request = service.parse_logout_request(
            fields["SAMLRequest"], binding, relay_state=fields.get("RelayState"), sigalg=fields.get("SigAlg"), signature=fields.get("Signature")
        )
        check(request.message.name_id.text == answer.name_id.text, "whom it is about")
        response = service.create_logout_response(request.message, [binding], sign=binding == BINDING_HTTP_POST)
        browser.send(service.apply_binding(binding, str(response), idp["slo_url"], fields.get("RelayState", ""), response=True, sign=True))
        said(f"logout begun at kernoid, by {binding.rsplit(':')[-1]}")
    check(len(names) == 1, "the persistent identifier stays")

    # A session ended by an administrator: no browser is there.
    settings["slo_soap_url"] = soap_url
    admin.api("PATCH", f"/v1/applications/{application}", {"saml": settings}, token)
    Soap.entity, Soap.received = service, []
    browser = Browser()
    answer, session = login(BINDING_HTTP_REDIRECT, browser)
    current = browser.api("GET", "/v1/sessions/current", token=session)
    admin.api("DELETE", f"/v1/accounts/{current['account']['id']}/sessions/{current['id']}", token=admin.log_in())
    request = heard()
    check(request.name_id.text == answer.name_id.text, "whom the SOAP request is about")
    said("logout by SOAP, for a session an administrator ended")

    # A login that begins at kernoid.
    config.setattr("sp", "allow_unsolicited", True)
    open_service = Saml2Client(config=config)
    browser = Browser()
    session = browser.log_in()
    arrived = browser.finish(browser.go(f"{idp['entity_id']}/start/{application}"), session)
    answer = open_service.parse_authn_request_response(arrived["fields"]["SAMLResponse"], BINDING_HTTP_POST, {})
    check("alice@firma.test" in str(answer.get_identity()) and arrived["fields"]["RelayState"] == "/home", "a login begun at kernoid")
    said("a login that begins at kernoid")


def as_service(admin):
    """pysaml2 logs people in to kernoid."""
    token = admin.log_in()
    metadata = Browser().http.get(f"{KERNOID}/idp/saml/metadata").text
    config = IdPConfig().load({
        **COMMON,
        "entityid": PROVIDER,
        "service": {"idp": {
            **SHA256,
            "endpoints": {
                "single_sign_on_service": [(f"{PROVIDER}/sso", BINDING_HTTP_REDIRECT), (f"{PROVIDER}/sso", BINDING_HTTP_POST)],
                "single_logout_service": [(f"{PROVIDER}/slo", BINDING_HTTP_REDIRECT), (f"{PROVIDER}/slo", BINDING_HTTP_POST), (f"{OTHER}/soap", BINDING_SOAP)],
            },
            "want_authn_requests_signed": True, "logout_requests_signed": True, "logout_responses_signed": True,
            "policy": {"default": {"name_form": NAME_FORMAT_URI, "attribute_restrictions": None, "lifetime": {"minutes": 5}}},
        }},
        "metadata": {"inline": [metadata]},
    })
    provider = Server(config=config)
    provider.sec.encrypt_assertion = functools.partial(provider.sec.encrypt_assertion, key_type="aes-256")
    with open(f"{WORK}/certificate.pem", encoding="ascii") as file:
        certificate = file.read()
    settings = {
        "sso_url": f"{PROVIDER}/sso", "slo_url": f"{PROVIDER}/slo", "slo_soap_url": f"{OTHER}/soap",
        "certificates": [certificate], "sign_requests": True, "email_attribute": MAIL,
    }
    new = {"name": "pysaml2", "issuer": PROVIDER, "auto_create": True, "saml": settings}
    identifier = admin.api("POST", "/v1/identity-providers", new, token)["id"]
    said("kernoid as a service: pysaml2 takes in its metadata")

    def login(binding, browser):
        arrived = browser.go(browser.api("POST", "/v1/idp-logins", {"identity_provider": identifier})["url"])
        check(arrived["url"] == f"{PROVIDER}/sso" and arrived["binding"] == binding, f"the login request: {arrived}")
        fields = arrived["fields"]
        request = provider.parse_authn_request(
            fields["SAMLRequest"], binding, relay_state=fields.get("RelayState"), sigalg=fields.get("SigAlg"), signature=fields.get("Signature")
        )
        name = NameID(format=NAMEID_FORMAT_PERSISTENT, text="bob-at-the-provider")
        response = provider.create_authn_response(
            {"mail": ["bob@firma.test"]}, name_id=name, userid="bob", authn={"class_ref": PASSWORDPROTECTEDTRANSPORT},
            sign_response=True, sign_assertion=True, encrypt_assertion=True, **provider.response_args(request.message),
        )
        sent = provider.apply_binding(BINDING_HTTP_POST, str(response), f"{KERNOID}/idp/saml/acs", fields.get("RelayState", ""), response=True)
        back = browser.send(sent)
        login = parse_qs(urlsplit(back["url"]).fragment)
        check("login" in login, f"back at the login UI: {back}")
        return browser.api("POST", "/v1/idp-logins/session", {"login": login["login"][0]})["session"]["token"]

    for binding, called in ((BINDING_HTTP_REDIRECT, "redirect"), (BINDING_HTTP_POST, "post")):
        settings.update(sso_binding=called, slo_binding=called)
        admin.api("PATCH", f"/v1/identity-providers/{identifier}", {"saml": settings}, token)
        browser = Browser()
        session = login(binding, browser)
        said(f"kernoid as a service: a login, signed and encrypted, request by {binding.rsplit(':')[-1]}")
        arrived = browser.go(browser.api("POST", "/v1/sessions/current/logout", token=session)["redirect"])
        check(arrived["url"] == f"{PROVIDER}/slo" and arrived["binding"] == binding, f"the logout request: {arrived}")
        fields = arrived["fields"]
        request = provider.parse_logout_request(
            fields["SAMLRequest"], binding, relay_state=fields.get("RelayState"), sigalg=fields.get("SigAlg"), signature=fields.get("Signature")
        )
        check(request.message.name_id.text == "bob-at-the-provider", "whom the logout is about")
        response = provider.create_logout_response(request.message, [binding], sign=binding == BINDING_HTTP_POST)
        browser.send(provider.apply_binding(binding, str(response), f"{KERNOID}/idp/saml/slo", fields.get("RelayState", ""), response=True, sign=True))
        said(f"kernoid as a service: logout, by {binding.rsplit(':')[-1]}")

    Soap.entity, Soap.received = provider, []
    browser = Browser()
    session = login(binding, browser)
    current = browser.api("GET", "/v1/sessions/current", token=session)
    admin.api("DELETE", f"/v1/accounts/{current['account']['id']}/sessions/{current['id']}", token=admin.log_in())
    check(heard().name_id.text == "bob-at-the-provider", "whom the SOAP request is about")
    said("kernoid as a service: logout by SOAP, for a session an administrator ended")


listener = http.server.ThreadingHTTPServer(("127.0.0.1", PORT + 1), Soap)
threading.Thread(target=listener.serve_forever, daemon=True).start()
as_identity_provider(Browser())
as_service(Browser())
print("SAML works with pysaml2, in both roles")
