| Test | Requirement | Description | Verdict | Note |
|---|---|---|---|---|
| 01 | SR3 | Protected endpoint with no cookie | PASS | got 401, expected 401 |
| 02 | SR3 / QAS1 | Anonymous (pre-login) sid on protected endpoint | PASS | got 401, expected 401 |
| 03 | SR3 | Forged / guessable sid values | PASS | all 401 |
| 04 | SR3 | All protected endpoints x {no cookie, anonymous sid} | PASS | non-401: []; item intact: True |
| 05 | SR3 / SR6 | Replay of a sid after logout | PASS | before=200, after=401 |
| 06 | SR4 / QAS2 | user1 GETs user2's item | PASS | got 404, expected 404 |
| 07 | SR4 | user1 PUTs user2's item; item must be unchanged | PASS | PUT=404, unchanged=True |
| 08 | SR4 | user1 DELETEs user2's item; item must survive | PASS | DELETE=404, owner GET=200 |
| 09 | SR4 | Cross-user PUT with malformed bodies still returns 404 (not 400) | PASS | all 404, so no validation oracle |
| 10 | SR4 / QAS2 | Cross-user vs nonexistent item are indistinguishable | PASS | identical status+body |
| 11 | SR4 | GET /api/items only lists own items; owner_id param ignored | PASS | owners seen={1}, filter changed result=False |
| 12 | SR4 | Enumerate every item id as user1: 200 only for owned, else 404 | PASS | swept 1..16; owned=[1, 2]; mismatches=[] |
| 13 | SR5 / QAS2 | Owner and admin can read the item (200) | PASS | owner=200, admin=200, admin-nonexistent=404 |
| 14 | Task 2 (IDOR) | PUT with owner_id/id in body must not transfer ownership | PASS | user1 GET=200, user2 GET=404 |
| 15 | Task 2 (vertical privilege) | /api/admin/users as user, anonymous and admin | FINDING | access is denied (no escalation), but 403 vs the 404 used for items confirms the admin route exists (low severity) |
| 16 | SR4 / Task 2 | Out-of-range integer id in the URL | FINDING | unhandled server error instead of 404: {('user1', 'GET'): 500, ('user1', 'PUT'): 500, ('user1', 'DELETE'): 500, ('admin', 'GET'): 500, ('admin', 'PUT'): 500, ('admin', 'DELETE'): 500} |
| 17 | Task 2 | Malformed item ids return clean 4xx, never 5xx | PASS | {'abc': 404, '-1': 404, '0': 404, '1.5': 404, '1/': 404, '1%20': 404, '%00': 404, '1;2': 404, '1%27': 404, '..%2Fitems%2F1': 404} |
| 18 | SR4 / Task 2 | PATCH / OPTIONS / HEAD on someone else's item | INFO | [('PATCH', 405), ('OPTIONS', 200)] is not 404 as SR4's literal wording says, but it is identical for nonexistent ids, so nothing leaks |
