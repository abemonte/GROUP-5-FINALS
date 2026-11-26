# Brief Report: LabLedger

## Selected case study and problem description

This project implements Case Study 5, Computer Laboratory Usage and Billing System. It tracks completed sessions on a 30-computer laboratory, calculates charges by user type and minutes used, and reports which computers were used most on a selected date.

The application is a locally hosted website with an HTML, CSS, and JavaScript front end and a C++ backend. This is the website format requested for the project. The supplied PDF describes a C++ console application, so this website format does not satisfy that console-only requirement literally; confirm the format with the instructor if strict compliance is expected.

## Data structures used

- `UsageSession` stores the session ID, user ID, user name, user type, date, computer number, minutes used, and final usage fee.
- `UserAccount` stores an authorized username, password salt, and password hash.
- `HttpRequest` stores a browser request's method, path, version, headers, and body.
- `std::vector<UsageSession>` stores usage records in memory while the server runs.
- `std::vector<UserAccount>` stores authorized accounts loaded from `authorized_users.txt`.
- `std::map<std::string, std::string>` stores HTTP headers and active login-token-to-username mappings.
- `int byComputer[31]` totals daily minutes for computer numbers 1 through 30; index 0 is unused.
- Fixed-size `std::array` values hold cryptographic salts and hashes.

## Major functions

- `validDate` checks the date format and confirms it is a real calendar date.
- `hourlyRate` selects the hourly rate for Student, Faculty, or Guest.
- `calculateFee` prorates the hourly rate by minutes and applies the 10% discount for sessions longer than 120 minutes.
- `loadRecords` and `saveRecords` read and write the pipe-separated usage data file.
- `loadUsers`, `saveUsers`, `addAccount`, and `authenticate` manage authorized accounts and password verification.
- `createInviteCode` and `verifyInviteCode` generate and validate the signup code; only its salted hash is stored.
- `handleRequest` routes sign-in, invite-code signup, session, and report requests from the website.
- `sessionsJson` and `reportJson` prepare records and daily totals for the browser.
- `serveStatic` sends the website's HTML, CSS, and JavaScript files.
- `runServer` starts the local HTTP server; `main` loads files, creates an invite code if needed, and handles operator commands.

## Test cases

| # | Input or action | Expected result |
|---|---|---|
| 1 | Start with saved records in `usage_records.txt` | The records load and appear in the sessions view. |
| 2 | Sign up with a valid, unique username, password, and verification code | The account is created and signed in. |
| 3 | Sign up with an incorrect verification code | The server rejects signup and creates no account. |
| 4 | Add a Student session of 150 minutes | Base fee PHP 62.50, discount PHP 6.25, final fee PHP 56.25; the record is saved. |
| 5 | Enter an invalid date, computer number 31, or zero minutes | Validation rejects the invalid data and the record is not saved. |
| 6 | Search for a missing user ID or select a date with no sessions | The website gives a clear no-results message. |
| 7 | Generate a report where two computers have equal maximum minutes | The report lists both tied computers. |

The C++ backend compiled with C++20 and was exercised for login/signup, access control, record loading/saving, billing, and report output.

## Website screenshots

These screenshots were captured from the current website using fictional demonstration records. They are safe to include in a project submission.

- [Login page](screenshots/website/01-login.png)
- [Invite-code signup page](screenshots/website/02-invite-signup.png)
- [Overview dashboard](screenshots/website/03-overview.png)
- [Usage sessions](screenshots/website/04-usage-sessions.png)
- [Add-session form and fee estimate](screenshots/website/05-add-session.png)
- [Daily report](screenshots/website/06-daily-report.png)

