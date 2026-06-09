from pentai.tools.throttle import Throttle


class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_zero_rps_never_waits():
    slept = []
    Throttle(0, sleep=slept.append).wait()
    assert slept == []


def test_enforces_minimum_interval():
    clock = _Clock()
    slept = []
    th = Throttle(2.0, jitter=0.0, clock=clock, sleep=slept.append, rand=lambda: 0.0)
    th.wait()  # first call: slot is now, no sleep
    assert slept == []
    th.wait()  # immediately again: must wait the 0.5s interval
    assert slept == [0.5]


def test_jitter_extends_spacing():
    clock = _Clock()
    slept = []
    th = Throttle(1.0, jitter=1.0, clock=clock, sleep=slept.append, rand=lambda: 1.0)
    th.wait()
    th.wait()
    assert slept == [2.0]  # interval 1.0 * (1 + jitter*rand) = 2.0
