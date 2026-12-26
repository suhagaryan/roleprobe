# roleprobe

Tests whether an API gives each user only what they should have. It finds broken access control, including IDOR, by sending the same request as different users and comparing the results with the rules you set.

**Level:** advanced. **Needs:** Python 3.10 or later, with no other packages.

> Use it only on systems you own or have written permission to test.

## Try it in two minutes

The project includes a deliberately broken API that listens only on your computer.

```bash
# Terminal 1
python3 demo/vulnerable_api.py

# Terminal 2
python3 -m roleprobe demo/plan.json --allow-writes --html report.html
```

Open `report.html` to see who could reach what. Then restart the API with `--fixed` and run the test again. The findings should disappear.

## Write a plan

A plan lists test accounts, requests and who should be allowed:

```json
{
  "authorized": true,
  "target": "https://staging.example.com",
  "identities": {
    "alice": { "headers": { "Authorization": "Bearer ${ALICE_TOKEN}" } },
    "bob": { "headers": { "Authorization": "Bearer ${BOB_TOKEN}" } },
    "anonymous": {}
  },
  "checks": [
    {
      "name": "Read Alice's invoice",
      "path": "/api/invoices/1001",
      "owner": "alice",
      "allow": ["alice"],
      "markers": ["alice@example.com"]
    }
  ]
}
```

- `${ALICE_TOKEN}` is read from an environment variable, so tokens stay out of the file.
- `markers` are pieces of private text that should appear only when access was really given.

## How it decides

1. The owner makes the request first. If that fails, the check is marked for review, because nothing can be concluded.
2. Every other account makes the same request.
3. `401`, `403`, `404` and redirects count as refused.
4. For a success reply, it looks for a marker. Without markers, it compares the reply with the owner's.
5. The outcome is compared with `allow`.

Step 4 matters because some APIs refuse access but still reply with status `200`. Checking status codes alone would report those by mistake.

For requests that change data, outsiders go before the owner, and an accepted write counts as access.

## Safety

- Refuses to run unless the plan states that you have permission
- Stays on the target host and never follows redirects
- Skips requests that change data unless you add `--allow-writes`
- Limits the request rate, five per second by default
- Leaves tokens and response bodies out of reports

## Results

| Exit code | Meaning |
|---|---|
| 0 | Every check behaved as planned |
| 1 | At least one access control problem |
| 2 | Invalid plan or file error |
| 3 | No problem confirmed, but something needs a manual check |

## Code map

| File | Job |
|---|---|
| `roleprobe/config.py` | Reads and validates the plan |
| `roleprobe/client.py` | Sends rate-limited requests |
| `roleprobe/engine.py` | Decides what each reply means |
| `roleprobe/report.py` | Writes text, JSON and HTML |
| `demo/vulnerable_api.py` | Practice API with four planted bugs |

## Limits

It tests only the requests in your plan. It does not discover endpoints or guess IDs. Confirm each finding by hand before reporting it.

## Test

```bash
python3 -m unittest -v
```

## License

MIT. See `LICENSE`.
