# SPDX-License-Identifier: MIT
"""What the USB4 specification requires from the registers.

Each requirement is a function with @rule in one of the files here. To add one, write it to the file
where it belongs, and a case for it to tests/test_spec.py. If you add a new file, import it below.
"""

from .base import RULES, Router
from . import adapters, displayport, links, paths, routers  # noqa: F401 (these add their rules to RULES)

__all__ = ["RULES", "check"]

NOT_ENUMERATED = "TopologyID Valid is not set in ROUTER_CS_3 so the router is not enumerated"


def check(devices, settled=True):
    """Returns what is wrong, and what was checked.

    The first has (severity, message, device, adapter, reference) of each rule that is not followed.
    If many adapters of a router fail the same way there is only one of them. If the state is not
    settled it can be replaced soon, and rules that need to fail for longer are not reported.
    """
    failures, routers = [], []
    results = [{"rule": rule.title, "section": rule.section, "target": rule.target.name,
                "checked": 0, "failed": 0} for rule in RULES]
    for device in devices:
        router = Router(device)
        if not router.is_readable:
            continue
        if not router.is_enumerated:
            # Nothing else is expected to be right then.
            failures.append(("warning", NOT_ENUMERATED, device, None, "USB4 spec, section 8.2.1.1"))
            continue
        routers.append((router, device))
    others = {(router.domain, router.route): router for router, _ in routers}
    for router, device in routers:
        router.others = others
        for rule, result in zip(RULES, results):
            checked, failed, found = rule.run(router)
            if rule.lasting and not settled:
                failed, found = 0, {}
            result["checked"] += checked
            result["failed"] += failed
            for message, numbers in found.items():
                if len(numbers) > 1:
                    message += f", adapters {', '.join(map(str, numbers[:-1]))} and {numbers[-1]}"
                failures.append((rule.severity, message, device, numbers[0] if numbers else None,
                                 rule.reference))
    return failures, {"routers": len(routers), "rules": results}
