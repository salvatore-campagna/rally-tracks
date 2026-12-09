# Licensed to Elasticsearch B.V. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Elasticsearch B.V. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

import json
import logging
import os

from esrally import exceptions
from shared.utils.track import mandatory


class IpDiagnosticsParamSource:
    """
    Serves one pre-computed IP diagnostic request per call, for a given diagnostic class and time window.

    The requests are written by tools/ip_discover.py from the indexed data, so that addresses, networks,
    ranges and time windows come from the real distribution and are identical across benchmark arms.
    """

    def __init__(self, track, params, **kwargs):
        self.logger = logging.getLogger(__name__)
        self.infinite = True
        diagnostic = mandatory(params, "diagnostic", "ip-diagnostic")
        window = mandatory(params, "window", "ip-diagnostic")
        params_file = mandatory(params, "ip-params-file", "ip-diagnostic")
        if not os.path.isabs(params_file):
            params_file = os.path.join(track.root, params_file)
        with open(params_file, "r", encoding="utf-8") as f:
            spec = json.load(f)
        try:
            entry = spec["diagnostics"][diagnostic][window]
        except KeyError as e:
            raise exceptions.InvalidSyntax(f"No diagnostic [{diagnostic}] for window [{window}] in [{params_file}]") from e
        self._request = {
            "method": "POST",
            "path": entry["path"],
            "body": entry["body"],
            "headers": {"Content-Type": "application/json"},
        }
        self.logger.info("IP diagnostic [%s] window [%s] kind [%s]", diagnostic, window, entry.get("kind"))

    def partition(self, partition_index, total_partitions):
        return self

    def params(self):
        return dict(self._request)
