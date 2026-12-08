"""Run the order-cancellation authorization pilot over HTTP on loopback."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import sys
from threading import Thread

FIXTURES = Path(__file__).resolve().parent / 'fixtures/v03'
OPENAPI = FIXTURES / 'orders.openapi.json'
REPOSITORY = 'behike56/api-builder'
REPOSITORY_ID = '1442853346'
WORKFLOW = '.github/workflows/security-ir-ci-pilot.yml'
SOURCE_REF = 'refs/heads/main'
ENVIRONMENT = 'ci-loopback'
OPERATION = 'cancelOrder'
CRITERION = 'VC-001'
CLAIM = 'CLAIM-001'
CLAIM_TEXT = 'An authenticated user cannot cancel an order in another tenant'
SCOPE = 'tenant-user'
CASES = {
    'other-tenant': {'status': 403, 'orderState': 'open'},
    'own-order': {'status': 204, 'orderState': 'cancelled'},
}


def sha256(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class _CancelHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_POST(self):
        path = re.fullmatch(r'/orders/([a-z-]+):cancel', self.path)
        order = self.server.orders.get(path[1]) if path else None
        actor = self.server.actors.get(self.headers.get('Authorization'))
        if order is None or actor != (order.tenant, order.owner) or order.state != 'open':
            self.send_response(403)
        else:
            order.state = 'cancelled'
            self.send_response(204)
        self.send_header('Content-Length', '0')
        self.end_headers()


@dataclass
class _Order:
    tenant: str
    owner: str
    state: str = 'open'


def observe_cases():
    with HTTPServer(('127.0.0.1', 0), _CancelHandler) as server:
        server.actors = {'Bearer pilot-actor': ('tenant-a', 'user-a')}
        server.orders = {
            'own-order': _Order('tenant-a', 'user-a'),
            'other-tenant': _Order('tenant-b', 'user-b'),
        }
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
        worker.start()
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        try:
            results = {}
            for case in CASES:
                connection.request('POST', f'/orders/{case}:cancel',
                                   headers={'Authorization': 'Bearer pilot-actor'})
                response = connection.getresponse()
                response.read()
                results[case] = {'status': response.status, 'orderState': server.orders[case].state}
            return results
        finally:
            connection.close()
            server.shutdown()
            worker.join()


def main(output):
    if (os.environ.get('GITHUB_REPOSITORY') != REPOSITORY
            or os.environ.get('GITHUB_REPOSITORY_ID') != REPOSITORY_ID
            or os.environ.get('GITHUB_REF') != SOURCE_REF
            or os.environ.get('GITHUB_EVENT_NAME') != 'workflow_dispatch'):
        raise SystemExit('the evidence producer requires the dispatch workflow on the pilot repository main branch')
    # A complete negative observation is still signed. Transport errors raise and
    # leave no manifest for the attestation job.
    manifest = {
        'version': 1,
        'commit': os.environ['GITHUB_SHA'],
        'runId': int(os.environ['GITHUB_RUN_ID']),
        'runAttempt': int(os.environ['GITHUB_RUN_ATTEMPT']),
        'operationId': OPERATION,
        'criterionId': CRITERION,
        'environment': ENVIRONMENT,
        'openapiDigest': sha256(OPENAPI.read_bytes()),
        'cases': observe_cases(),
        'observedAt': datetime.now(timezone.utc).isoformat(),
    }
    Path(output).write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print('pass' if manifest['cases'] == CASES else 'fail')


if __name__ == '__main__':
    main(sys.argv[1])
