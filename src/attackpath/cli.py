"""apa: attack path analyzer.

    apa analyze examples/agency.yaml            # paths, minimum fixes, strategy comparison + HTML report
    apa experiment                              # research: patching strategies on generated networks
    apa bench                                   # how the algorithms scale with network size
    apa report                                  # figures + summary from experiment/bench results
"""
from __future__ import annotations

import argparse
from pathlib import Path


def cmd_analyze(args) -> None:
    from . import graph, model, report

    net = model.load(args.network)
    ag = graph.build(net)
    res = report.analyze(ag, k=args.paths)
    print(report.console(ag, res))
    if args.html:
        out = Path(args.html)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.html_report(ag, res), encoding="utf-8")
        print(f"\nInteractive report: {out}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="apa", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze one network description (YAML)")
    a.add_argument("network")
    a.add_argument("--paths", type=int, default=5, help="how many attack paths to list")
    a.add_argument("--html", default="results/report.html", help="where to write the HTML report ('' to skip)")
    a.set_defaults(func=cmd_analyze)

    from . import experiment
    experiment.add_commands(sub)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
