#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Run XBTC signature differentials and targeted interpreter/signer sanitizers.

Requires built Ninja/CMake trees, including the candidate's test_bitcoin. The script writes its own objects to WORK_DIR.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import cache
import hashlib
from pathlib import Path
import shlex
import subprocess

HERE = Path(__file__).resolve().parent
SANITIZE = ['-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-omit-frame-pointer', '-O1', '-g1']


@cache
def commands(build, target):
    return subprocess.check_output(['ninja', '-C', build, '-t', 'commands', target], text=True).splitlines()


def compile_object(build, out, file, base=None, flags=()):
    target = 'test_bitcoin' if flags else 'bitcoind'
    row = next(c for c in commands(build, target) if ' -c ' in c and c.rstrip().endswith('/' + (base or file)))
    cmd = shlex.split(row)
    source = file if base else cmd[cmd.index('-c') + 1]
    target = out / (Path(file).stem + '.o')
    cmd = cmd[:min(cmd.index('-MD') if '-MD' in cmd else len(cmd), cmd.index('-o'))] + list(flags) + ['-c', source, '-o', target]
    subprocess.run(cmd, check=True, cwd=build)
    return target


def link(build, binary, target, objects, flags=()):
    line = commands(build, target)[-1]
    command = shlex.split(line)
    assert command[:2] == [':', '&&'] and command[-2:] == ['&&', ':']
    libraries = command[command.index('-o') + 2:-2]
    subprocess.run([command[2], *flags, *objects, '-o', binary, *libraries], check=True, cwd=build)


def vectors(build, out):
    obj = compile_object(build, out, HERE / 'unified_vectors.cpp', 'script/interpreter.cpp')
    binary = out / 'vectors'
    link(build, binary, 'bitcoind', [obj])
    return subprocess.check_output([binary])


def sanitized(build, out):
    def instrument(file):
        return compile_object(build, out, file, flags=SANITIZE)
    with ThreadPoolExecutor(3) as pool:
        interp, signer, suite = pool.map(instrument, ['script/interpreter.cpp', 'script/sign.cpp', 'test/sighash_tests.cpp'])
    fuzz = compile_object(build, out, HERE.parents[1] / 'src/test/fuzz/eval_script.cpp', 'script/interpreter.cpp', SANITIZE)
    driver = compile_object(build, out, HERE / 'eval_script_driver.cpp', 'script/interpreter.cpp', SANITIZE)
    link(build, out / 'eval-fuzz', 'test_bitcoin', [interp, fuzz, driver], SANITIZE)
    link(build, out / 'script-tests', 'test_bitcoin',
         [interp, signer, suite, build / 'src/test/CMakeFiles/test_bitcoin.dir/main.cpp.o'], SANITIZE)
    subprocess.run([out / 'eval-fuzz'], check=True)
    print('100000 deterministic EvalScript corpus inputs passed', flush=True)
    subprocess.run([out / 'script-tests', '--run_test=sighash_tests/unified*', '--report_level=detailed'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate_build', type=Path)
    parser.add_argument('work_dir', type=Path)
    parser.add_argument('--reference-build', type=Path, help='compare raw Unified signature digests')
    parser.add_argument('--sanitize', action='store_true', help='instrument and exercise candidate interpreter and signer')
    args = parser.parse_args()
    if not args.reference_build and not args.sanitize:
        parser.error('specify --reference-build and/or --sanitize')
    build = args.candidate_build.resolve()
    out = args.work_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if args.reference_build:
        ref_out = out / 'reference'
        ref_out.mkdir(exist_ok=True)
        reference = vectors(args.reference_build.resolve(), ref_out)
        candidate = vectors(build, out)
        assert reference == candidate, 'raw signature vector results differ'
        print(f'{len(candidate.splitlines())} signature digest/return values match; SHA256 = {hashlib.sha256(candidate).hexdigest()}', flush=True)
    if args.sanitize:
        sanitized(build, out)
