# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The rApp footprint and its clean-up, against a fake rApp Manager, ACM, Kong, CAPIF and Helm."""
import json
import unittest

from smo_ops_agent import actions, rapps as R
from tests.fakes import Deploy, config

U1, U2, C1 = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "cccccccc-cccc-cccc-cccc-cccccccccccc"


class FakeKube:
    def __init__(self):
        self.rapps = {}
        self.rows = []                       # acm
        self.kong = []
        self.releases = set()
        self.sent = []
        self.login = ("u", "p")

    def services(self, ns):
        names = {"nonrtric": ["rappmanager", "oran-nonrtric-kong-admin", "capifcore"], "onap": ["policy-clamp-runtime-acm"]}[ns]
        return [{"metadata": {"name": n}, "spec": {"clusterIP": f"10.0.{i}.1"}} for i, n in enumerate(names)]

    def http_get(self, url, auth=None, timeout=5, limit=4000):
        if url.endswith("/rapps"):
            return 200, json.dumps(list(self.rapps.values()))
        if "/rapps/" in url:
            n = url.rsplit("/", 1)[1]
            return (200, json.dumps(self.rapps[n])) if n in self.rapps else (404, "")
        if "/services?" in url:
            return 200, json.dumps({"data": self.kong})
        if url.endswith("/routes"):
            return 200, json.dumps({"data": [{"id": "r1"}]})
        if "/instances/" in url:
            iid = url.rsplit("/", 1)[1]
            row = next((r for r in self.rows if r["instanceId"] == iid), None)
            return (200, json.dumps({"deployState": "UNDEPLOYED"})) if row else (404, "")
        return 404, ""

    def http_send(self, method, url, body=None, auth=None, timeout=15):
        self.sent.append((method, url, body, bool(auth)))
        if method == "DELETE" and "/instances/" in url:
            self.rows = [r for r in self.rows if r["instanceId"] != url.rsplit("/", 1)[1]]
        return 204, ""

    def pods(self):
        return [{"metadata": {"namespace": "onap", "name": "onap-policy-postgres-primary-x"}, "status": {"phase": "Running"}}]

    def acm_select(self, pod, sql):
        ds = {v: k for k, v in R.DEPLOY.items()}
        rs = {v: k for k, v in R.RESULT.items()}
        return "\n".join(f"{r['instanceId']},{r['compositionId']},{r['name']},{ds[r['deployState']]},0,{rs[r['changeResult']]},{';'.join(r['releases'])}" for r in self.rows)

    def helm_releases(self):
        return [{"namespace": "nonrtric", "name": n} for n in self.releases]

    def secret_login(self, ns, name):
        return self.login


def kong(api, name="svc-x", apf="APF_id_x"):
    return {"id": f"id-{name}", "name": name, "tags": [f"apiId: {api}", f"apfId: {apf}"]}


class FootprintTests(unittest.TestCase):
    def setUp(self):
        self.k = FakeKube()
        self.cfg = config(Deploy())
        self.r = R.Rapps(self.k, self.cfg)

    def test_reported_deployed_but_nothing_running_with_a_stuck_acm_row_is_leftovers(self):
        self.k.rapps["kpi"] = {"name": "kpi", "state": "PRIMED", "rappInstances": {"i1": {"rappInstanceId": "i1", "state": "DEPLOYED", "acm": {"acmInstanceId": U1}}}}
        self.k.rows = [{"instanceId": U1, "compositionId": C1, "name": "kpi-instance-1", "deployState": "DEPLOYING", "changeResult": "FAILED", "releases": ["kpi"]}]
        fp = self.r.footprint("kpi")
        self.assertFalse(fp["running"])
        self.assertEqual(fp["verdict"]["state"], "leftovers")
        self.assertIn("DEPLOYING (FAILED)", fp["verdict"]["advice"][0])

    def test_sme_left_behind_by_an_undeploy_is_named_with_the_502_it_causes(self):
        self.k.rapps["kpi"] = {"name": "kpi", "state": "PRIMED", "rappInstances": {}, "rappResources": {"sme": {"serviceApis": ["kpi-api"]}}}
        self.k.kong = [kong("api_id_kpi-api", "kpi"), kong("api_id_a1-policy-http", "pms")]
        fp = self.r.footprint("kpi")
        self.assertEqual(fp["kong_services"], ["api_id_kpi-api"])          # the platform's own PMS registration is not the rApp's
        self.assertIn("502", " ".join(fp["verdict"]["advice"]))

    def test_the_platforms_own_registrations_are_never_removed(self):
        self.k.rapps["kpi"] = {"name": "kpi", "state": "PRIMED", "rappInstances": {}, "rappResources": {"sme": {"serviceApis": ["kpi-api"]}}}
        self.k.kong = [kong("api_id_kpi-api", "kpi"), kong("api_id_a1-policy-http", "pms"), kong("api_id_rapp-http", "rappmanager")]
        gone = self.r.clear_sme(self.r.footprint("kpi"))
        self.assertIn("kong:kpi", gone)
        deleted = [u for m, u, *_ in self.k.sent if m == "DELETE"]
        self.assertFalse(any("id-pms" in u or "id-rappmanager" in u for u in deleted))

    def test_a_row_sharing_the_running_release_is_kept(self):
        self.k.rapps["kpi"] = {"name": "kpi", "state": "PRIMED", "rappInstances": {"i1": {"rappInstanceId": "i1", "state": "DEPLOYED", "acm": {"acmInstanceId": U1}}}}
        self.k.rows = [{"instanceId": U1, "compositionId": C1, "name": "kpi-instance-1", "deployState": "DEPLOYED", "changeResult": "NO_ERROR", "releases": ["kpi"]},
                       {"instanceId": U2, "compositionId": C1, "name": "kpi-instance-0", "deployState": "DEPLOYED", "changeResult": "NO_ERROR", "releases": ["kpi"]}]
        self.k.releases = {"kpi"}
        fp = self.r.footprint("kpi")
        go, keep = R.plan(fp)
        self.assertEqual(go, [])
        self.assertIn("would uninstall the running rApp", keep[0][1])

    def test_an_undeploy_is_never_ordered_for_a_row_whose_release_is_gone(self):
        row = {"instanceId": U1, "compositionId": C1, "name": "kpi-instance-1", "deployState": "UNDEPLOYING", "changeResult": "FAILED", "releases": ["kpi"]}
        ok, why = self.r.release_row(row, sleep=lambda s: None)
        self.assertFalse(ok)
        self.assertIn("wedge", why)
        self.assertEqual(self.k.sent, [])

    def test_acm_changes_need_the_login_switched_on(self):
        self.k.releases = {"kpi"}
        row = {"instanceId": U1, "compositionId": C1, "name": "kpi-instance-1", "deployState": "UNDEPLOYING", "changeResult": "FAILED", "releases": ["kpi"]}
        with self.assertRaises(PermissionError):
            self.r.release_row(row, sleep=lambda s: None)
        self.cfg.use_logins = True
        self.k.rows = [row]
        ok, why = self.r.release_row(row, sleep=lambda s: None)
        self.assertTrue(ok, why)
        self.assertEqual([m for m, *_ in self.k.sent], ["PUT", "DELETE"])
        self.assertTrue(all(a for *_, a in self.k.sent))                  # sent with the login

    def test_a_stuck_row_nobody_owns_is_a_finding_and_an_owned_one_is_not_double_counted(self):
        self.k.rapps["kpi"] = {"name": "kpi", "state": "PRIMED", "rappInstances": {}}
        self.k.rows = [{"instanceId": U2, "compositionId": C1, "name": "ghost", "deployState": "UNDEPLOYING", "changeResult": "TIMEOUT", "releases": []}]
        f = R.findings(self.r)
        self.assertEqual([x["cause"] for x in f], ["acm-stuck"])
        self.assertEqual(f[0]["kind"], "rapp")

    def test_the_guarded_action_refuses_a_row_that_belongs_to_an_rapp(self):
        self.k.rapps["kpi"] = {"name": "kpi", "state": "PRIMED", "rappInstances": {"i1": {"rappInstanceId": "i1", "state": "UNDEPLOYED", "acm": {"acmInstanceId": U1}}}}
        self.k.rows = [{"instanceId": U1, "compositionId": C1, "name": "kpi-instance-1", "deployState": "UNDEPLOYING", "changeResult": "FAILED", "releases": ["kpi"]}]
        orig = R.Rapps
        R.Rapps = lambda kube, cfg: orig(self.k, cfg)
        try:
            with self.assertRaises(actions.Refused):
                actions.execute(self.cfg, None, {"action": "release_acm_instance", "namespace": "nonrtric", "workload": "x", "kind": "rapp", "instance_id": U1},
                                operator_approved=True, logs_read=True, history=[], key="k", sleep=lambda s: None)
        finally:
            R.Rapps = orig


if __name__ == "__main__":
    unittest.main()
