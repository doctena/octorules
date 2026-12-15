"""A sync deletes lists and rule groups only after the phase writes.

A phase rule can reference a list (``$name``) or deploy a rule group until the
phase write replaces it, and Cloudflare refuses to delete either while it is
referenced (error 10041), which failed the whole sync.
"""

from unittest.mock import MagicMock

from octorules.commands._sync import _apply_lists, _apply_single_zone, _delete_lists
from octorules.phases import get_phase
from octorules.planner import (
    ChangeType,
    CustomRulesetPlan,
    ListPlan,
    PhasePlan,
    RuleChange,
    ZonePlan,
)
from octorules.provider.base import BaseProvider, Scope
from octorules.provider.exceptions import ProviderError

_PHASE = get_phase("fakeprov.redirect_rules")
_SCOPE = Scope(account_id="acct-1", label="account")


def _provider() -> tuple[MagicMock, list[str]]:
    """A provider that records the order of its writes."""
    calls: list[str] = []
    prov = MagicMock(spec=BaseProvider)
    prov.max_workers = 1

    def record(name, result=None):
        def _call(*_args, **_kwargs):
            calls.append(name)
            return result

        return _call

    prov.put_phase_rules.side_effect = record("put_phase_rules", 0)
    prov.delete_list.side_effect = record("delete_list")
    prov.delete_custom_ruleset.side_effect = record("delete_custom_ruleset")
    prov.put_list_items.side_effect = record("put_list_items", "op-1")
    prov.poll_bulk_operation.return_value = "completed"
    return prov, calls


def _zone_plan(*, phase_change=True, delete_list=False, delete_group=False, update_list=False):
    zp = ZonePlan(zone_name="account")
    if phase_change:
        change = RuleChange(ChangeType.REMOVE, "uses-the-list", _PHASE)
        zp.phase_plans.append(PhasePlan(phase=_PHASE, changes=[change]))
    if delete_list:
        zp.list_plans.append(
            ListPlan(list_name="old", list_id="list-1", list_kind="redirect", delete=True)
        )
    if update_list:
        zp.list_plans.append(
            ListPlan(
                list_name="kept",
                list_id="list-2",
                list_kind="ip",
                changes=[RuleChange(ChangeType.ADD, "1.2.3.4", _PHASE)],
                prepared_items=[{"ip": "1.2.3.4"}],
            )
        )
    if delete_group:
        zp.custom_ruleset_plans.append(
            CustomRulesetPlan(
                ruleset_name="old group",
                phase="http_request_firewall_custom",
                ruleset_id="rs-1",
                delete=True,
            )
        )
    return zp


def test_list_is_deleted_after_the_phase_write():
    prov, calls = _provider()
    _, synced, error = _apply_single_zone(_zone_plan(delete_list=True), {}, _SCOPE, prov)
    assert error is None
    assert calls == ["put_phase_rules", "delete_list"]
    assert "account/list:old" in synced


def test_rule_group_is_deleted_after_the_phase_write_and_before_lists():
    prov, calls = _provider()
    zp = _zone_plan(delete_list=True, delete_group=True)
    _, _, error = _apply_single_zone(zp, {}, _SCOPE, prov)
    assert error is None
    assert calls == ["put_phase_rules", "delete_custom_ruleset", "delete_list"]


def test_list_updates_still_precede_the_phase_write():
    prov, calls = _provider()
    _, _, error = _apply_single_zone(_zone_plan(update_list=True), {}, _SCOPE, prov)
    assert error is None
    assert calls == ["put_list_items", "put_phase_rules"]


def test_a_failed_phase_write_deletes_nothing():
    prov, _ = _provider()
    prov.put_phase_rules.side_effect = ProviderError("refused")
    zp = _zone_plan(delete_list=True, delete_group=True)
    _, _, error = _apply_single_zone(zp, {}, _SCOPE, prov)
    assert error is not None
    prov.delete_list.assert_not_called()
    prov.delete_custom_ruleset.assert_not_called()


def test_deletes_run_without_phase_changes():
    prov, calls = _provider()
    zp = _zone_plan(phase_change=False, delete_list=True, delete_group=True)
    _, synced, error = _apply_single_zone(zp, {}, _SCOPE, prov)
    assert error is None
    assert calls == ["delete_custom_ruleset", "delete_list"]
    assert "account/list:old" in synced


def test_apply_lists_leaves_deletes_to_delete_lists():
    prov, calls = _provider()
    zp = _zone_plan(phase_change=False, delete_list=True)
    assert _apply_lists(zp, _SCOPE, prov) == ([], None)
    assert calls == []
    synced, error = _delete_lists(zp, _SCOPE, prov)
    assert (synced, error) == (["account/list:old"], None)
    assert calls == ["delete_list"]
