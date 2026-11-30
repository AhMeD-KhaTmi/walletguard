from scripts.collect_model_test import expected_runs


def test_model_test_seeds_are_disjoint_from_training_and_budget_validation():
    jobs = expected_runs()
    seeds = {job["seed"] for job in jobs}
    assert not seeds & {101, 102, 103, 201, 202, 203}
    assert len({job["run_id"] for job in jobs}) == len(jobs)


def test_predeclared_matrix_is_three_benign_and_three_dow_paces():
    jobs = expected_runs()
    benign = [job for job in jobs if job["workload"] == "benign"]
    dow = [job for job in jobs if job["workload"] == "dow"]

    assert [job["run_id"] for job in benign] == [
        f"conditional-test-benign-r{rep}" for rep in (1, 2, 3)]
    assert {job["journey"] for job in benign} == {"fixed-v1"}
    assert {job["users"] for job in benign} == {10}
    assert {job["seconds"] for job in benign} == {120}

    assert [job["dow_pace_s"] for job in dow] == [0.5, 1.0, 2.0]
    assert {job["users"] for job in dow} == {3}
    assert {job["seconds"] for job in dow} == {60}
    assert all(job["journey"] is None for job in dow)
