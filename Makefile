.PHONY: all
all: release

# ----------------------------------------------------------------------------
# Swift
# ----------------------------------------------------------------------------

SWIFT_FILES = Sources Tests Package.swift

.PHONY: debug
debug:
	swift build

# The lookup tests query the Safe Browsing service of the system.
.PHONY: test
test:
	swift test

.PHONY: format
format: brew
	swiftformat $(SWIFT_FILES) --verbose

.PHONY: lint
lint: brew
	swiftformat $(SWIFT_FILES) --lint

.PHONY: clean
clean:
	swift package clean

# ----------------------------------------------------------------------------
# Xcode
# ----------------------------------------------------------------------------

PRODUCT_NAME = asbs
PROJECT_NAME = safebrowsing
PACKAGE_NAME = $(PROJECT_NAME)-Package
CONFIG_PATH ?= $(PROJECT_NAME).xcconfig
XCODE_FLAGS = -xcconfig $(CONFIG_PATH) -destination platform=macOS

INSTALL_PATH ?= /usr/local/bin/
ARCHIVE_PATH  = /tmp/$(PRODUCT_NAME).zip
PRODUCT_PATH  = /tmp/$(PROJECT_NAME).dst/usr/local/bin/$(PRODUCT_NAME)

.PHONY: release
release: xcode
	xcodebuild build -scheme $(PRODUCT_NAME) $(XCODE_FLAGS) -configuration Release

.PHONY: xcode-debug
xcode-debug: xcode
	xcodebuild build -scheme $(PRODUCT_NAME) $(XCODE_FLAGS) -configuration Debug

.PHONY: xcode-test
xcode-test: xcode
	xcodebuild test -scheme $(PACKAGE_NAME) $(XCODE_FLAGS)

.PHONY: xcode-clean
xcode-clean: xcode
	xcodebuild clean -scheme $(PRODUCT_NAME) $(XCODE_FLAGS) -alltargets
	rm -rf /tmp/$(PROJECT_NAME).dst

.PHONY: install
install: release
	cp $(PRODUCT_PATH) $(INSTALL_PATH)

.PHONY: zip
zip: release
	rm -f $(ARCHIVE_PATH)
	zip -j $(ARCHIVE_PATH) $(PRODUCT_PATH) LICENSE

# ----------------------------------------------------------------------------
# Setup dependencies
# ----------------------------------------------------------------------------

.PHONY: xcode
xcode:
	xcode-select --print-path
	xcodebuild -runFirstLaunch

.PHONY: brew
brew: xcode
	[ -f /etc/paths.d/*brew ] \
	|| /bin/bash -c "$$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" \
	&& eval "$$(/usr/libexec/path_helper)" \
	&& ( HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_OFFLINE=1 brew bundle check --no-upgrade --file Brewfile || brew bundle --file Brewfile )

# ----------------------------------------------------------------------------
# Housekeeping
# ----------------------------------------------------------------------------

# Kept: the local Xcode settings.
.PHONY: distclean
distclean: clean xcode-clean
	git clean -dx --force --exclude local.xcconfig
