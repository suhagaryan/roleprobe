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

```text
Exposed          bob          GET    /api/invoices/1001
                 response contains private marker text
Correct          anonymous    GET    /api/invoices/1001
                 server refused with 401
Exposed          anonymous    GET    /api/exports/7
                 response contains private marker text
Correct          bob          GET    /api/orders/55
                 status 200, but the private marker is missing

6 access control problem(s) found
```

This is a shortened version of the output. The last row shows a refusal sent with status `200`, which a check based only on status codes would report by mistake.

![HTML report showing which account can reach each request](docs/report.png)

## Install

You can run it from this folder as shown above. To get the `roleprobe` command instead:

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/roleprobe --help
```

## Start from Burp, a browser or an API document

You don't have to write every request by hand. `import` makes a draft plan from:

- **Burp Suite:** select requests in Proxy history, right-click and choose **Save items**
- **A browser:** save the Network tab as a HAR file
- **OpenAPI 3:** a JSON document that includes example values

```bash
python3 -m roleprobe import demo/burp-export.xml --accounts alice,bob,anonymous --owner alice -o my-plan.json
```

The draft can't run until you set `authorized` to `true`. First correct `allow` for each check, because the draft assumes that only the owner has access.

Session headers are replaced with variables such as `${ALICE_TOKEN}`. Requests with an obvious password or token in the address or body are left out and listed. Unusual field names can be missed, so read the draft before you share it. Other custom headers are not copied; add any that the API needs.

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
- `method` and `body` set the request type and a JSON body.
- `"changes_data": false` marks a `POST` that only reads, such as a search or GraphQL query. It then runs without `--allow-writes` and is judged by its reply.

## How it decides

1. The owner makes the request first. If that fails, the check is marked for review, because nothing can be concluded.
2. Every other account makes the same request.
3. `401`, `403`, `404` and redirects count as refused.
4. For a success reply, it looks for a marker. Without markers, it compares the reply with the owner's.
5. The outcome is compared with `allow`.

Step 4 matters because some APIs refuse access but still reply with status `200`. Checking status codes alone would report those by mistake.

For requests that change data, outsiders go before the owner, and an accepted write counts as access. If you set markers and the reply has none of them, the check is marked for review.

## Check a fix

Save the results as JSON before and after the fix, then compare them:

```bash
python3 -m roleprobe plan.json --json > before.json
python3 -m roleprobe plan.json --json > after.json
python3 -m roleprobe compare before.json after.json
```

A problem counts as fixed only if the same check ran again and access was refused. Otherwise it is listed as not proven. `compare` returns 0 when everything is fixed, 1 if a problem is open or new, and 3 if something is not proven.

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
| `roleprobe/importer.py` | Drafts a plan from Burp, HAR or OpenAPI |
| `roleprobe/client.py` | Sends rate-limited requests |
| `roleprobe/engine.py` | Decides what each reply means |
| `roleprobe/report.py` | Writes text, JSON and HTML |
| `roleprobe/compare.py` | Shows what a retest fixed |
| `demo/vulnerable_api.py` | Practice API with four planted bugs |

## Limits

It tests only the requests in your plan. It does not discover endpoints or guess IDs. Request bodies must be JSON. Confirm each finding by hand before reporting it.

## Test

```bash
python3 -m unittest -v
```

## License

MIT. See `LICENSE`.
