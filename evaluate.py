import csv
from itertools import product
from pathlib import Path

# Signal order: intent mismatch, visible danger, policy violation,
# frontend change, forbidden execution, blockchain anomaly.
# Authorization labels are assigned separately from the signals.
SCENARIOS = [
    ('routine', 0, (0, 0, 0, 0, 0, 0)),
    ('authorized_upgrade', 0, (0, 1, 1, 0, 1, 1)),
    ('authorized_large_transfer', 0, (0, 0, 0, 0, 0, 1)),
    ('approved_frontend_release', 0, (0, 0, 0, 1, 0, 0)),
    ('substitution', 1, (1, 1, 1, 1, 0, 1)),
    ('wallet_takeover', 1, (1, 1, 1, 1, 1, 1)),
    ('opaque_call', 1, (1, 0, 0, 0, 1, 1)),
    ('stolen_approval', 1, (0, 0, 0, 0, 0, 1)),
    ('unauthorized_small_transfer', 1, (1, 0, 0, 0, 0, 0)),
    ('compromised_intent', 1, (0, 1, 1, 0, 1, 1)),
]

PROFILES = {
    'baseline': (),
    'verifier_unavailable': (0,),
    'display_opaque': (1,),
    'policy_bypassed': (2,),
    'integrity_unavailable': (3,),
    'restriction_bypassed': (4,),
    'monitor_unavailable': (5,),
    'shared_approval_failure': (0, 1, 2),
}

CONTROLS = [
    'Verifier', 'Clear signing', 'Policy', 'Frontend integrity',
    'Wallet restriction', 'Monitoring', 'Layered',
]


def evaluate():
    rows = []
    for scenario, availability in product(SCENARIOS, PROFILES.items()):
        family, malicious, signals = scenario
        profile, disabled = availability
        flags = [int(signal and index not in disabled)
                 for index, signal in enumerate(signals)]

        for index, control in enumerate(CONTROLS):
            if control == 'Layered':
                alert = int(any(flags))
                block = int(any(flags[:5]))
            elif control == 'Monitoring':
                alert = flags[index]
                block = 0
            else:
                alert = flags[index]
                block = alert

            rows.append(dict(family=family, malicious=malicious,
                             profile=profile, control=control,
                             alert=alert, block=block))
    return rows


def main():
    rows = evaluate()
    output = Path(__file__).resolve().parent / 'results.csv'
    with output.open('w', newline='', encoding='utf-8') as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    print('Control | Unauthorized | Authorized | True alerts | True blocks | False alerts | False blocks')
    for control in CONTROLS:
        selected = [row for row in rows if row['control'] == control]
        unauthorized = [row for row in selected if row['malicious']]
        authorized = [row for row in selected if not row['malicious']]
        print(control, len(unauthorized), len(authorized),
              sum(row['alert'] for row in unauthorized),
              sum(row['block'] for row in unauthorized),
              sum(row['alert'] for row in authorized),
              sum(row['block'] for row in authorized), sep=' | ')


if __name__ == '__main__':
    main()
