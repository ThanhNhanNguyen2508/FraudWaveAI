import re

import pytest

from fraudweave_guardian.cache import new_screening_id
from fraudweave_guardian.contracts import SCREENING_ID_PATTERN
from fraudweave_guardian.roles import map_role
from tests.conftest import screen_request


@pytest.mark.parametrize(
    ("span", "role"),
    [
        ("GVCN", "teacher"),
        ("cô giáo chủ nhiệm", "teacher"),
        ("cán bộ công an", "police"),
        ("Thủ quỹ lớp", "treasurer"),
        ("admin nhóm", "admin"),
        ("nhân viên ngân hàng", "bank_staff"),
        ("tổng đài viên CSKH", "org_support"),
        ("nhân viên điện lực", "org_staff"),
        ("shipper", "other"),
    ],
)
def test_role_mapping(span, role):
    assert map_role(span) == role


def test_screening_ids_are_opaque_and_unique():
    ids = {new_screening_id() for _ in range(1000)}
    assert len(ids) == 1000
    assert all(re.fullmatch(SCREENING_ID_PATTERN, i) for i in ids)


def test_request_repr_hides_message_and_name():
    request = screen_request("Mình là cô Lan, chuyển tiền vào MB 0071001234567")
    assert "0071001234567" not in repr(request) and "Co Lan" not in repr(request)
