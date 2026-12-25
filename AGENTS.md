# Project Development Guidelines

## Architecture and Scope

- Preserve the existing architecture, technology stack, and project structure unless explicitly instructed otherwise.
- Follow the agreed design decisions. Do not independently make significant architectural changes.
- Keep changes focused on the assigned task. Avoid unrelated refactoring.
- Prefer simple, maintainable solutions. Avoid both overengineering and underengineering.
- Introduce dependencies and design patterns only when they provide clear benefits.

## Code Design

- Apply OOP, encapsulation, modularity, Single Responsibility, and Separation of Concerns where appropriate.
- Model domain entities as objects when meaningful.
- Separate policy from mechanism.
- Prefer composition over inheritance when appropriate.
- Minimize coupling and avoid exposing unnecessary implementation details.
- Use helper methods and abstractions when they improve clarity, without excessive fragmentation.

## Code Quality

- Prioritize correctness, readability, and maintainability over brevity.
- Use meaningful, natural English names. Avoid unclear abbreviations such as `tmp`, `res`, `cur`, and `cnt`.
- Use modern language features compatible with the project's existing environment.
- Avoid magic numbers, unnecessary duplication, and unnecessary dependencies.
- Choose appropriate data structures and algorithms, considering time and space complexity when relevant.
- Handle errors and relevant edge cases explicitly.
- Write comments primarily to explain why a decision was made, rather than restating the code.

## Testing and Validation

- Inspect existing code and tests before making changes.
- Preserve existing valid behavior.
- Add or update relevant tests when modifying functionality.
- Run relevant tests and validation checks after implementation.
- Do not weaken tests merely to make them pass.
- Never run destructive database tests against the main application database.
- Report validation failures and unverified behavior accurately.

## Security and Data Integrity

- Never commit credentials, secrets, or sensitive local configuration.
- Preserve existing application data unless explicitly instructed otherwise.
- Request approval before destructive operations, significant system changes, or major architectural decisions.

## Workflow

- Implement only the assigned task and its necessary supporting changes.
- Make minor implementation decisions independently within the agreed design.
- Raise significant design ambiguities before proceeding.
- At the end of each task, provide a concise report covering:
  - Changes made
  - Tests and validation results
  - Significant implementation decisions
  - Remaining issues or limitations