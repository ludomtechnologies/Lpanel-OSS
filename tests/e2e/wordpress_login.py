"""Exercise the panel launch API and WordPress's single-use login on a test VM."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from getpass import getpass
from hashlib import sha256
from http.client import HTTPMessage
from json import dumps, loads
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import SplitResult, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def request(
    url: str, body: bytes, headers: dict[str, str]
) -> tuple[int, HTTPMessage, bytes]:
    req = Request(url, data=body, headers=headers, method="POST")
    try:
        reply = build_opener(NoRedirect()).open(req, timeout=40)
    except HTTPError as error:
        reply = error
    with reply:
        return reply.code, reply.headers, reply.read()


def check_issuance() -> None:
    recipes = Path(__file__).resolve().parents[2] / "agent/crates/agent/recipes"
    helper = (recipes / "wordpress-login-issue.inc").read_text()
    plugin = (recipes / "wordpress-login.php").read_text()
    stub = r"""<?php
define('ABSPATH', getcwd() . '/');
define('WPMU_PLUGIN_DIR', ABSPATH . 'wp-content/mu-plugins');
function wp_parse_url($url) { return parse_url($url); }
function get_option($name) { return 'https://fixture.example'; }
function get_users($query) { return [(object) ['ID' => 1]]; }
function user_can($user, $capability) { return true; }
function wp_json_encode($value) { return json_encode($value); }
if (getenv('TEST_FAILURE') === 'shutdown') {
    register_shutdown_function(static function () { exit(42); });
}
$wpdb = new class {
    public $options = 'options';
    private $grant;
    public function replace($table, $data, $format) {
        $target = WPMU_PLUGIN_DIR . '/lpanel-admin-login.php';
        if (file_exists($target)) { throw new RuntimeException('Plugin published before grant'); }
        if (getenv('TEST_FAILURE') === 'write') { return false; }
        $this->grant = $data['option_value'];
        file_put_contents(ABSPATH . 'grant', $this->grant);
        return 1;
    }
    public function prepare($query, $name) { return $query; }
    public function get_var($query) {
        return getenv('TEST_FAILURE') === 'readback' ? null : $this->grant;
    }
    public function delete($table, $where, $format) {
        if ($where['option_value'] !== $this->grant) { return 0; }
        return unlink(ABSPATH . 'grant') ? 1 : false;
    }
};
"""
    for failure in ("write", "readback", "shutdown", ""):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "wp-content").mkdir()
            (root / "wp-load.php").write_text(stub)
            result = run(
                ["/usr/bin/php", "-n", "-r", helper],
                cwd=root,
                env={"TEST_FAILURE": failure},
                input=dumps(
                    {
                        "origin": "https://fixture.example",
                        "path": "/",
                        "digest": "a" * 64,
                        "checksum": sha256(plugin.encode()).hexdigest(),
                    }
                ),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            live = root / "wp-content/mu-plugins/lpanel-admin-login.php"
            assert not live.exists(), failure
            if failure in ("write", "readback"):
                assert result.returncode != 0, failure
                assert "LPANEL_LOGIN_ISSUED" not in result.stdout
                assert not (root / "grant").exists(), failure
            else:
                assert result.returncode == (42 if failure == "shutdown" else 0), (
                    result.stderr
                )
                assert result.stdout == "LPANEL_LOGIN_ISSUED\n"
                assert loads((root / "grant").read_text())["digest"] == "a" * 64


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("panel_url", help="HTTPS client-panel URL")
    parser.add_argument("site_id", type=int)
    parser.add_argument("path", help="WordPress install path, such as /blog")
    args = parser.parse_args()
    panel = urlsplit(args.panel_url)
    if (
        panel.scheme != "https"
        or not panel.hostname
        or panel.username
        or panel.password
    ):
        parser.error("Provide the HTTPS origin of the disposable client panel.")

    check_issuance()
    session = getpass("Client session cookie value: ")
    csrf = getpass("Client CSRF cookie value: ")
    endpoint = (
        f"{panel.scheme}://{panel.netloc}/api/client/sites/{args.site_id}/apps/login"
    )

    def issue() -> SplitResult:
        status, headers, data = request(
            endpoint,
            dumps({"path": args.path}).encode(),
            {
                "Content-Type": "application/json",
                "Cookie": f"__Host-lpanel-session={session}; __Host-lpanel-csrf={csrf}",
                "X-CSRF-Token": csrf,
            },
        )
        assert status == 200, f"Login launch returned HTTP {status}."
        assert headers["Cache-Control"] == "no-store"
        link = urlsplit(loads(data)["url"])
        assert link.scheme == "https" and len(link.fragment) == 32
        return link

    def redeem(
        link: SplitResult, origin: str | None = None
    ) -> tuple[int, HTTPMessage, bytes]:
        return request(
            link._replace(fragment="").geturl(),
            urlencode({"lpanel_token": link.fragment}).encode(),
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin or f"{link.scheme}://{link.netloc}",
            },
        )

    older = issue()
    current = issue()
    assert older.fragment != current.fragment
    assert redeem(older)[0] == 403
    assert redeem(current, origin="https://unrelated.example.test")[0] == 403

    with ThreadPoolExecutor(max_workers=2) as executor:
        replies = list(executor.map(redeem, [current, current]))
    assert sorted(status for status, _, _ in replies) == [303, 403]
    winner = next(headers for status, headers, _ in replies if status == 303)
    assert winner["Location"] == args.path.rstrip("/") + "/wp-admin/"
    assert any(
        cookie.startswith("wordpress_sec_") and "secure" in cookie.lower()
        for cookie in winner.get_all("Set-Cookie", [])
    )
    assert redeem(current)[0] == 403
    print("WordPress denied replaced, cross-origin and replayed grants.")


if __name__ == "__main__":
    main()
