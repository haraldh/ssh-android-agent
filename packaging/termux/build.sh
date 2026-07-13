# Recipe for termux-packages (or TUR). Copy to
# <termux-packages>/packages/ssh-android-agent/build.sh, then fill in
# TERMUX_PKG_SRCURL's real repo URL and the tarball's SHA256.
TERMUX_PKG_HOMEPAGE=https://github.com/haraldh/ssh-android-agent
TERMUX_PKG_DESCRIPTION="ssh-agent whose key lives in the Android hardware Keystore (via Termux:API)"
TERMUX_PKG_LICENSE="MIT"
TERMUX_PKG_MAINTAINER="@haraldh"
TERMUX_PKG_VERSION=0.1.0
TERMUX_PKG_SRCURL=https://github.com/haraldh/ssh-android-agent/archive/v${TERMUX_PKG_VERSION}.tar.gz
TERMUX_PKG_SHA256=FILL_ME_IN
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_DEPENDS="termux-api"
TERMUX_PKG_BUILD_IN_SRC=true

termux_step_pre_configure() {
	termux_setup_rust
}

termux_step_make() {
	local BUILD_TYPE=
	if [ $TERMUX_DEBUG_BUILD = false ]; then
		BUILD_TYPE=--release
	fi

	cargo build --jobs $TERMUX_PKG_MAKE_PROCESSES \
		--target $CARGO_TARGET_NAME ${BUILD_TYPE}
}

termux_step_make_install() {
	local BUILD_TYPE=release
	if [ $TERMUX_DEBUG_BUILD = true ]; then
		BUILD_TYPE=debug
	fi
	install -Dm700 -t $TERMUX_PREFIX/bin \
		target/${CARGO_TARGET_NAME}/${BUILD_TYPE}/ssh-android-agent
}
