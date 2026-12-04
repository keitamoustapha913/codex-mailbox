"""Regression cases for bounded offline native evidence."""

from copy import deepcopy
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock

from qualification_fixture import completed_assignments, pages
from qualification_responder import FINAL_TEXT


class AssignmentTests(TestCase):
    def setUp(self):
        self.items = [
            {"turnId": "assigned", "item": {"id": "u1", "type": "userMessage", "clientId": "task"}},
            {"turnId": "assigned", "item": {"id": "tool", "type": "dynamicToolCall",
                                            "phase": "final_answer", "text": FINAL_TEXT}},
            {"turnId": "assigned", "item": {"id": "final", "type": "agentMessage",
                                            "phase": "final_answer", "text": FINAL_TEXT}},
        ]
        self.turns = [{"id": "assigned", "status": "completed"}, {"id": "anchor", "status": "completed"}]

    def test_exact_typed_final_separate_from_tool_output(self):
        self.assertEqual(completed_assignments(self.items, self.turns, ("task",), "anchor"),
                         {"task": "assigned"})
        self.assertEqual(completed_assignments(self.items[:-1], self.turns, ("task",), "anchor"), {})
        self.assertEqual(completed_assignments(self.items, self.turns, ("other-task",), "anchor"), {})

    def test_ambiguity_and_incorrect_turn_do_not_count(self):
        items = deepcopy(self.items)
        items.append({"turnId": "assigned", "item": {**items[-1]["item"], "id": "conflict"}})
        self.assertEqual(completed_assignments(items, self.turns, ("task",), "anchor"), {})
        self.assertEqual(completed_assignments(self.items, self.turns, ("task",), "assigned"), {})
        self.turns[0]["status"] = "interrupted"
        self.assertEqual(completed_assignments(self.items, self.turns, ("task",), "anchor"), {})

    def test_duplicate_native_identity_is_invalid(self):
        with self.assertRaises(RuntimeError):
            completed_assignments(self.items + self.items, self.turns, ("task",), "anchor")


class PageTests(IsolatedAsyncioTestCase):
    async def test_complete_cursor_chain(self):
        client = AsyncMock()
        client.result.side_effect = [{"data": [1], "nextCursor": "next"}, {"data": [2]}]
        self.assertEqual(await pages(client, "thread/items/list", "thread"), [1, 2])
        self.assertEqual(client.result.await_args_list[1].args[1]["cursor"], "next")

    async def test_repeated_cursor_rejected(self):
        client = AsyncMock()
        client.result.return_value = {"data": [1], "nextCursor": "duplicate"}
        with self.assertRaises(RuntimeError):
            await pages(client, "thread/items/list", "thread")
        self.assertEqual(client.result.await_count, 2)
