import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const NAME = 'io.github.aayampokhrel.InputShare.Cursor';
const PATH = '/io/github/aayampokhrel/InputShare/Cursor';
const XML = `<node><interface name="${NAME}">
    <method name="Read">
        <arg type="i" direction="out"/><arg type="i" direction="out"/>
        <arg type="i" direction="out"/><arg type="i" direction="out"/>
        <arg type="b" direction="out"/>
    </method>
    <method name="Place">
        <arg type="i" direction="in"/><arg type="i" direction="in"/>
    </method>
</interface></node>`;

export default class InputShare extends Extension {
    enable() {
        this._watch = Gio.bus_watch_name_on_connection(Gio.DBus.session, NAME,
            Gio.BusNameWatcherFlags.NONE,
            (_bus, _name, owner) => { this._owner = owner; },
            () => { this._owner = null; });
        this._object = Gio.DBusExportedObject.wrapJSObject(XML, this);
        this._object.export(Gio.DBus.session, PATH);
    }

    disable() {
        this._object.unexport();
        this._object = null;
        Gio.bus_unwatch_name(this._watch);
        this._owner = null;
    }

    _allowed(call) {
        if (this._owner && call.get_sender() === this._owner)
            return true;
        call.return_dbus_error('org.freedesktop.DBus.Error.AccessDenied', 'InputShare is inactive');
        return false;
    }

    ReadAsync(_args, call) {
        if (!this._allowed(call))
            return;
        const [x, y, mods] = global.get_pointer();
        const mask = Clutter.ModifierType;
        const buttons = mask.BUTTON1_MASK | mask.BUTTON2_MASK | mask.BUTTON3_MASK |
            mask.BUTTON4_MASK | mask.BUTTON5_MASK;
        call.return_value(new GLib.Variant('(iiiib)', [
            global.screen_width, global.screen_height, x, y, Boolean(mods & buttons),
        ]));
    }

    PlaceAsync([x, y], call) {
        if (!this._allowed(call))
            return;
        if (x < 0 || y < 0 || x >= global.screen_width || y >= global.screen_height) {
            call.return_dbus_error('org.freedesktop.DBus.Error.InvalidArgs', 'Outside desktop');
            return;
        }
        const backend = global.stage.get_context?.().get_backend() ?? Clutter.get_default_backend();
        const seat = backend.get_default_seat();
        // Leave the Shell overview corner along one axis before crossing its barriers.
        const [px, py] = global.get_pointer();
        if (px === 0 && py === 0)
            seat.warp_pointer(18, 0);
        seat.warp_pointer(x, y);
        call.return_value(null);
    }
}
