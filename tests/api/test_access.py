"""Only the admin sees who else has an account; invite links ask the invited
person for their own name and password, and never break each other."""
from tests.api.test_live import KEY, client  # noqa: F401  (fixture)


def _as(client, name):
    from hydrasentinel import auth
    client.cookies.clear()
    cookie = auth.open_session(name, "127.0.0.1")
    client.cookies.set(auth.COOKIE, cookie)
    return {"X-HP-CSRF": auth.csrf_token(cookie)}


def _operator():
    from hydrasentinel import auth
    auth.write_credential("bob", "another long passphrase")
    assert not auth.is_admin("bob") and auth.is_admin("op")


def test_the_access_database_is_the_admins_alone(client):
    _operator()
    sql = {"db": "login", "sql": "select username from users"}

    _as(client, "bob")
    assert [d["db"] for d in client.get("/api/v1/schema").json()] == ["capture"]
    assert client.get("/api/v1/query", params=sql).json()["rows"] == []

    client.cookies.clear()
    key = {"X-API-Key": KEY}
    assert [d["db"] for d in client.get("/api/v1/schema", headers=key).json()] == ["capture"]
    assert client.get("/api/v1/query", params=sql, headers=key).json()["rows"] == []

    _as(client, "op")
    assert "login" in [d["db"] for d in client.get("/api/v1/schema").json()]
    assert sorted(r[0] for r in client.get("/api/v1/query", params=sql).json()["rows"]) == ["bob", "op"]
    inv = client.get("/api/v1/query", params={"db": "login", "sql": "select link_token from invites"}).json()
    assert all(v == "•" * 8 for row in inv["rows"] for v in row)


def test_an_operator_sees_only_their_own_account(client):
    _operator()
    csrf = _as(client, "op")
    client.post("/api/v1/accounts/invite", json={"username": None, "uses": 1}, headers=csrf)
    admin = client.get("/api/v1/accounts").json()
    assert {u["username"] for u in admin["users"]} == {"op", "bob"} and len(admin["invites"]) == 1

    _as(client, "bob")
    mine = client.get("/api/v1/accounts").json()
    assert [u["username"] for u in mine["users"]] == ["bob"] and mine["invites"] == []


def test_a_new_link_does_not_break_the_one_already_sent(client):
    from hydrasentinel import auth
    csrf = _as(client, "op")
    links = [client.post("/api/v1/accounts/invite", json={"username": None, "uses": 1}, headers=csrf).json()
             for _ in range(2)]
    assert all(link["for"] is None for link in links)          # no name asked for
    tokens = [link["link"].rsplit("/", 1)[1] for link in links]
    assert all(auth.get_invite(t) for t in tokens)
    # each person picks their own name
    assert auth.redeem_invite(tokens[0], "first long passphrase", "carol") == "carol"
    assert auth.redeem_invite(tokens[1], "second long passphrase", "dave") == "dave"
    assert not auth.get_invite(tokens[0])                      # one use each
