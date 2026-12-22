"""
The simulated user: while a sample runs, the pointer glides around the screen and clicks or double-clicks every few
seconds, as someone busy at the PC would. Some samples wait for that before doing anything, to tell a sandbox from a
desktop: pafish's click and double-click checks each give the user 3 seconds, so a click comes about every 2 seconds
and a double-click about every 3.

Clicks land only in the middle of the screen: away from the taskbar, the Start button and the corners where windows
have their close buttons.
"""

import asyncio
import random

FULL = 32767  # pointer coordinates run 0..FULL across the screen
SAFE_X = (6000, 26000)  # where clicks may land
SAFE_Y = (6000, 24000)
CLICK, DOUBLE = 0.3, 0.55  # chance of a click and of a double-click at the end of a glide into the middle
MIDDLE = 0.8  # share of glides that end in the middle of the screen, where clicks may land
PAUSE = (0.3, 1.0)  # seconds between glides


def plan(rng, x, y):
    """[(x, y)] glide points to the next target, and what to do there: None, "click" or "double"."""
    if rng.random() < MIDDLE:
        tx, ty = rng.randrange(SAFE_X[0], SAFE_X[1] + 1), rng.randrange(SAFE_Y[0], SAFE_Y[1] + 1)
    else:
        tx, ty = rng.randrange(2000, 30000), rng.randrange(2000, 30000)
    steps = rng.randrange(6, 14)
    points = [(x + (tx - x) * i // steps, y + (ty - y) * i // steps) for i in range(1, steps + 1)]
    action = None
    if SAFE_X[0] <= tx <= SAFE_X[1] and SAFE_Y[0] <= ty <= SAFE_Y[1]:
        r = rng.random()
        action = "double" if r < DOUBLE else "click" if r < DOUBLE + CLICK else None
    return points, action


async def run(vm, guest, rng=None):
    """Until cancelled; stops early if the backend can't move the pointer."""
    rng = rng or random.Random()
    x = y = FULL // 2
    try:
        while True:
            points, action = plan(rng, x, y)
            for px, py in points:  # a short glide, not a jump
                if not await vm.move_pointer(guest, px, py):
                    return
                await asyncio.sleep(rng.uniform(0.02, 0.06))
            x, y = points[-1]
            if action:
                await asyncio.sleep(rng.uniform(0.1, 0.4))
                await vm.click_pointer(guest, double=action == "double")
            await asyncio.sleep(rng.uniform(*PAUSE))
    except asyncio.CancelledError:
        pass
