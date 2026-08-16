# Recipe for termux-packages (or TUR). Copy to
# <termux-packages>/packages/ssh-android-agent/build.sh.
TERMUX_PKG_HOMEPAGE=https://github.com/haraldh/ssh-android-agent
TERMUX_PKG_DESCRIPTION="ssh-agent whose key lives in the Android hardware Keystore (via Termux:API)"
TERMUX_PKG_LICENSE="MIT"
TERMUX_PKG_MAINTAINER="Harald Hoyer <harald@hoyer.xyz>"
TERMUX_PKG_VERSION=0.1.1
TERMUX_PKG_SRCURL="https://github.com/haraldh/ssh-android-agent/archive/refs/tags/v${TERMUX_PKG_VERSION}.tar.gz"
TERMUX_PKG_SHA256=d4c474930facc64f269580e24d029308858a4180ab0433c750dba24c1374d230
TERMUX_PKG_DEPENDS="termux-api"
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_BUILD_IN_SRC=true

termux_step_pre_configure() {
	termux_setup_rust

	# Termux App 0.118.0 does not export TERMUX_APP__PACKAGE_NAME at
	# runtime, so compile the package name selected by this build into the
	# v0.1.1 fallback.
	local default_package_name_component_one="com."
	local default_package_name_component_two="termux"
	local default_package_name="${default_package_name_component_one}${default_package_name_component_two}"
	sed -i \
		"s%${default_package_name}%${TERMUX_APP__PACKAGE_NAME}%g" \
		"$TERMUX_PKG_SRCDIR/src/keystore.rs"
}

termux_step_make() {
	local -a BUILD_ARGS=("--release")
	if [[ "$TERMUX_DEBUG_BUILD" == "true" ]]; then
		BUILD_ARGS=()
	fi

	TERMUX_APP__PACKAGE_NAME="$TERMUX_APP__PACKAGE_NAME" \
		cargo build --jobs "$TERMUX_PKG_MAKE_PROCESSES" \
		--target "$CARGO_TARGET_NAME" "${BUILD_ARGS[@]}"
}

termux_step_make_install() {
	local BUILD_TYPE="release"
	if [[ "$TERMUX_DEBUG_BUILD" == "true" ]]; then
		BUILD_TYPE="debug"
	fi
	install -Dm700 -t "$TERMUX_PREFIX/bin" \
		"target/${CARGO_TARGET_NAME}/${BUILD_TYPE}/ssh-android-agent"
}
