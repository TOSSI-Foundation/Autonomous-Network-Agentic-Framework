# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Q139: Keycloak lost its realms -> the SMO ops agent makes them again with the install's own Job, only when every fact is read."""
import json

import pytest

from smo_ops_agent import catalogue, keycloak as kc
from smo_ops_agent.config import Config

LOG = ('Caused by: io.strimzi.kafka.oauth.common.HttpException: GET request to http://keycloak.smo:8080/realms/nonrtric-realm/'
       'protocol/openid-connect/certs failed with status 404: {"error":"Realm does not exist"}')
FINDING = {"namespace": "onap", "workload": "onap-strimzi-onap-strimzi-broker", "kind": "strimzipodset", "cause": "crash-loop",
           "detail": "CrashLoopBackOff", "pods": [{"name": "onap-strimzi-onap-strimzi-broker-0"}]}
JOB = {"metadata": {"name": "keycloak-init", "namespace": "smo", "uid": "u1", "resourceVersion": "9", "creationTimestamp": "x",
                    "labels": {"app": "kc", "controller-uid": "u1", "job-name": "keycloak-init"}},
       "spec": {"selector": {"matchLabels": {"controller-uid": "u1"}},
                "template": {"metadata": {"labels": {"controller-uid": "u1", "job-name": "keycloak-init", "app": "kc"}}, "spec": {"containers": []}}},
       "status": {"succeeded": 1}}


class Kube:
    def __init__(self, realm_codes, job=True):
        self.codes, self.job, self.calls, self.deleted = list(realm_codes), job, [], []
        self.job_runs = 0

    def services(self, ns):
        return [{"metadata": {"name": "keycloak"}, "spec": {"clusterIP": "10.43.0.9"}}]

    def http_get(self, url, *a, **k):
        if url.endswith("/realms/master"):
            return 200, "{}"
        code = self.codes.pop(0) if len(self.codes) > 1 else self.codes[0]
        return (404, '{"error":"Realm does not exist"}') if code == 404 else (code, "{}")

    def run(self, args, timeout=60):
        self.calls.append(args)
        if args[:3] == ["kubectl", "get", "jobs"]:
            return json.dumps({"items": [JOB] if self.job and args[4] == "smo" else []})
        if args[:3] == ["kubectl", "get", "job"]:
            return json.dumps({"status": {"succeeded": 1}})
        if args[:2] == ["kubectl", "create"]:
            self.job_runs += 1
        return ""

    def pods(self):
        return [{"metadata": {"namespace": "onap", "name": "onap-strimzi-onap-strimzi-broker-0"}, "status": {"containerStatuses": [{"ready": False}]}},
                {"metadata": {"namespace": "onap", "name": "onap-strimzi-onap-strimzi-broker-1"}, "status": {"containerStatuses": [{"ready": True}]}}]

    def delete_pod(self, ns, name):
        self.deleted.append(name)


def test_the_exact_keycloak_answer_in_a_crash_loop_is_a_known_issue():
    p = catalogue.known(FINDING, LOG)
    assert p["action"] == "restore_keycloak_realms" and p["realm"] == "nonrtric-realm" and p["keycloak"] == "http://keycloak.smo:8080"
    assert p["data_safe"] is True
    assert catalogue.known(FINDING, "Connection refused") is None                      # another crash: not this fix
    assert catalogue.known({**FINDING, "cause": "image-pull"}, LOG)["action"] == "none"  # image-pull keeps its own rules


def test_the_job_is_made_again_from_its_own_spec_only():
    j = kc.fresh(JOB)
    assert j["metadata"] == {"name": "keycloak-init", "namespace": "smo", "labels": {"app": "kc"}}
    assert "selector" not in j["spec"] and "status" not in j
    assert j["spec"]["template"]["metadata"]["labels"] == {"app": "kc"}


def test_the_full_fix_restarts_only_the_failing_pod():
    k = Kube([404, 200])
    res = kc.restore(Config(), k, catalogue.known(FINDING, LOG), sleep=lambda s: None)
    assert res["ok"] and k.job_runs == 1 and k.deleted == ["onap-strimzi-onap-strimzi-broker-0"]
    assert "made the Job smo/keycloak-init again" in res["did"]


def test_nothing_is_changed_when_keycloak_does_not_answer_as_expected():
    k = Kube([503])
    with pytest.raises(ValueError, match="nothing is changed"):
        kc.restore(Config(), k, catalogue.known(FINDING, LOG), sleep=lambda s: None)
    assert k.job_runs == 0 and k.deleted == []


def test_without_the_install_job_a_person_is_asked():
    k = Kube([404], job=False)
    with pytest.raises(ValueError, match="a person must restore them"):
        kc.restore(Config(), k, catalogue.known(FINDING, LOG), sleep=lambda s: None)
    assert k.job_runs == 0 and k.deleted == []


def test_realm_already_back_only_restarts_the_failing_pod():
    k = Kube([200])
    res = kc.restore(Config(), k, catalogue.known(FINDING, LOG), sleep=lambda s: None)
    assert k.job_runs == 0 and k.deleted == ["onap-strimzi-onap-strimzi-broker-0"] and "no Job needed" in res["did"]
