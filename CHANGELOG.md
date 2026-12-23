# Changelog

All notable changes to the LibHdHomerun-Docker project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial project documentation structure
- Comprehensive contribution guidelines
- Maintainer governance documentation
- Author attribution system

- Docker Hub overview (`DOCKERHUB-libhdhomerun-docker.md`) published automatically by the `Sync Docker Hub description` workflow
- `Create Release` workflow now uses the shared reusable release workflow
- `Check upstream libhdhomerun` workflow, which opens a pull request when upstream publishes a release
- A GitHub release and an image tag named after the upstream release (`20261204` gives `v2026.12.04`)
- The image records the built libhdhomerun release and commit, in labels and in `/libhdhomerun`
- `Cleanup Registry Tags` workflow, which removes old `ubuntu-update-*` tags from Docker Hub and GHCR

### Changed
- Updated project documentation to follow community standards
- Documentation-only changes no longer trigger builds, scans, tests or publishing
- The image builds the latest upstream libhdhomerun release instead of `master`
- Faster unit tests, which now run on pull requests only

### Deprecated

### Removed

### Fixed

### Security
- Implemented comprehensive Dockerfile security hardening
- Added multi-stage build with non-root user execution
- Pinned package versions for reproducible builds
- Minimized attack surface with --no-install-recommends
- Added architecture-specific build optimization (x86_64/ARM)
- Updated GitHub Actions to use SHA-pinned versions for supply chain security
- Enhanced container security with proper file permissions and capabilities dropping

## [v2025.05.06] - 2025-09-14

### Added
- Docker image for LibHdHomerun library
- Multi-architecture support (amd64, arm64)
- Automated CI/CD pipeline with GitHub Actions
- Docker Scout security scanning
- SonarQube code quality analysis
- Dependabot dependency management
- MIT License

### Documentation
- README with usage instructions
- Docker Hub integration
- Build and deployment workflows

---

## Release Notes Guidelines

### Version Format
- **vYYYY.MM.DD** (e.g., v2025.05.06)
- Date-based versioning for Docker images
- Optional semantic versioning for major releases

### Change Categories
- **Added**: New features
- **Changed**: Changes in existing functionality
- **Deprecated**: Soon-to-be removed features
- **Removed**: Removed features
- **Fixed**: Bug fixes
- **Security**: Security improvements
- **Documentation**: Documentation updates

### Entry Format
- Use present tense ("Add feature" not "Added feature")
- Reference issues/PRs when applicable: `- Fix memory leak (#123)`
- Credit contributors: `- Add ARM support (@contributor)`

### Release Process
1. Update CHANGELOG.md with new version
2. Merge to `main`
3. Run the `Create Release` workflow from `main` with the tag `vYYYY.MM.DD` (it defaults to a dry run)
4. The workflow creates the tag and the GitHub release with generated notes

---

## Contributors

Thanks to all contributors who help improve this project:

- **Luca Ferrarotti** (@lferrarotti74) - Project Creator & Maintainer

*Contributors are automatically added when they make their first contribution.*

---

**Note**: Dates use YYYY-MM-DD format. Unreleased changes are tracked at the top.