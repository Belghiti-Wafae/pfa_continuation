import json

import pytest

from src.eval_a2 import norm, validate_questions


def test_norm_ignores_row_order_and_column_aliases():
    actual = [{"hostname": "h2"}, {"hostname": "h1"}]
    reference = [{"asset": "h1"}, {"asset": "h2"}]

    assert norm(actual) == norm(reference)


def test_norm_ignores_aliases_but_preserves_column_order_and_association():
    first = [{"left": "A", "right": "B"}]
    reordered = [{"right": "B", "left": "A"}]
    crossed = [{"left": "B", "right": "A"}]
    renamed = [{"first_value": "A", "second_value": "B"}]

    assert norm(first) == norm(renamed)
    assert norm(first) != norm(reordered)
    assert norm(first) != norm(crossed)


def test_norm_preserves_duplicate_rows_and_rounds_numeric_values():
    with_duplicates = [{"score": 1.23456}, {"score": 1.23456}]
    single_row = [{"score": 1.23456}]
    rounded = [{"score": 1.23459}, {"score": 1.23459}]

    assert norm(with_duplicates) != norm(single_row)
    assert norm(with_duplicates) == norm(rounded)


def test_questions_file_has_thirty_unique_questions_and_references():
    with open("eval/questions.json", encoding="utf-8") as f:
        questions = validate_questions(json.load(f))

    assert len(questions) == 30
    assert len({question["id"] for question in questions}) == 30


def test_validate_questions_rejects_wrong_count():
    with pytest.raises(ValueError, match="exactement 30"):
        validate_questions([])
