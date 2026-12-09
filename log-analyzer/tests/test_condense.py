from analyzer.condense import condense, split_into_parts


def burst(n, src="PUBLIC_IP_1"):
    return [f"Jan 16 02:11:{i:02d} sshd[{100 + i}]: Failed password for root from {src} port {5000 + i}"
            for i in range(n)]


def test_repeated_pattern_keeps_first_and_last_line_and_counts_the_rest():
    lines = ["start"] + burst(10) + ["end"]
    out, omitted = condense("\n".join(lines))
    rows = out.splitlines()
    assert omitted == 8
    assert rows[0] == "start" and rows[-1] == "end"
    assert rows[1] == lines[1] and rows[3] == lines[10]  # first and last of the burst, verbatim
    assert "8 more lines like the one above omitted" in rows[2] and "10 times in total" in rows[2]


def test_different_sources_are_not_merged():
    out, omitted = condense("\n".join(burst(3, "PUBLIC_IP_1") + burst(3, "PUBLIC_IP_2")))
    assert omitted == 0 and "PUBLIC_IP_2" in out


def test_rare_patterns_are_left_alone():
    text = "\n".join(burst(4))
    assert condense(text) == (text, 0)


def test_split_respects_the_limit_and_keeps_every_line():
    lines = [f"line {i} " + "x" * 50 for i in range(100)]
    parts = split_into_parts("\n".join(lines), 1_000)
    assert len(parts) > 1 and all(len(p) <= 1_000 for p in parts)
    assert "\n".join(parts).splitlines() == lines


def test_overlong_line_is_cut():
    assert split_into_parts("y" * 50, 10) == ["y" * 10]
