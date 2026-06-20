let selectedDevice = null;
async function loadDevices() {
    const res = await fetch("/devices")

    const data = await res.json()

    let html = ""

    data.forEach(d => {

        html += `

        <div
            class="
                card
                bg-dark
                text-light
                mb-3
                ${cardBorderClass(
                    d.firmware_state_text
                )}
            "
            style="
                border-width:3px;
                border-left-width:8px;
                border-radius:12px;
            "
        >

            <div class="card-body">

                <div class="d-flex justify-content-between">

                    <div>

                        <h4>${d.device_id}</h4>

                        <div>
                            Firmware:
                            <b>${d.firmware_version}</b>
                        </div>

                        <div>
                            Status:
                            ${d.status}
                        </div>

                        <div>
                            OTA State:
                            ${otaBadge(
            d.firmware_state_text
        )}
                        </div>

                    </div>

                    <div>

                        <button
                            class="btn btn-primary"
                            onclick="toggleMeta('${d.device_id}')"
                        >
                            ${
                                selectedDevice === d.device_id
                                ? "Hide"
                                : "Details"
                            }
                        </button>

                    </div>

                </div>

                <div
                    id="meta-${d.device_id}"
                    style="display:${selectedDevice === d.device_id
                                ? ''
                                : 'none'
                            }"
                    class="mt-4"
                >

                    <div class="row">

                        <div class="col-md-4">

                            <h5>OTA Status</h5>

                            <table
                                class="table table-dark"
                            >

                                <tr>
                                    <td>State</td>
                                    <td>
                                    ${otaBadge(
                d.firmware_state_text
            )}
                                    </td>
                                </tr>

                                <tr>
                                    <td>Boot Confirmed</td>
                                    <td>
                                    ${d.boot_confirmed}
                                    </td>
                                </tr>

                                <tr>
                                    <td>Fail Count</td>
                                    <td>
                                    ${d.boot_fail_count}
                                    </td>
                                </tr>

                            </table>

                        </div>

                        <div class="col-md-4">

                            <h5>Address Map</h5>

                            <table
                                class="table table-dark"
                            >

                                <tr>
                                    <td>ACTIVE</td>
                                    <td>
                                    ${d.active_addr}
                                    </td>
                                </tr>

                                <tr>
                                    <td>ROLLBACK</td>
                                    <td>
                                    ${d.rollback_addr}
                                    </td>
                                </tr>

                                <tr>
                                    <td>OTA</td>
                                    <td>
                                    ${d.ota_addr}
                                    </td>
                                </tr>

                            </table>

                        </div>

                        <div class="col-md-4">

                            <h5>Slot Versions</h5>

                            <table
                                class="table table-dark"
                            >

                                <tr>
                                    <td>SLOT_A</td>
                                    <td>
                                    ${d.slot_a_version}
                                    </td>
                                </tr>

                                <tr>
                                    <td>SLOT_B</td>
                                    <td>
                                    ${d.slot_b_version}
                                    </td>
                                </tr>

                                <tr>
                                    <td>SLOT_C</td>
                                    <td>
                                    ${d.slot_c_version}
                                    </td>
                                </tr>

                            </table>

                        </div>

                    </div>

                    <hr>

                    <h5>Slot Layout</h5>

                    <div class="d-flex gap-3">

                        ${slotCard(
                "A",
                d.slot_a_version,
                d.active_slot,
                d.rollback_slot,
                "SLOT_A"
            )}

                        ${slotCard(
                "B",
                d.slot_b_version,
                d.active_slot,
                d.rollback_slot,
                "SLOT_B"
            )}

                        ${slotCard(
                "C",
                d.slot_c_version,
                d.active_slot,
                d.rollback_slot,
                "SLOT_C"
            )}

                    </div>

                </div>

            </div>

        </div>
        `
    })

    document.getElementById(
        "deviceContainer"
    ).innerHTML = html
}

setInterval(loadDevices, 3000)

loadDevices()

document.getElementById(
    "deployForm"
).onsubmit = async (e) => {

    e.preventDefault()

    const formData = new FormData(
        e.target
    )

    const res = await fetch("/deploy", {

        method: "POST",

        body: formData
    })

    const data = await res.json()

    if (data.status === "ok") {
        alert(
            "Firmware deployed successfully"
        )
    }
    else {
        alert(data.message)
    }
}

function toggleMeta(deviceId) {
    if (selectedDevice === deviceId) {
        selectedDevice = null;
    }
    else {
        selectedDevice = deviceId;
    }

    loadDevices();
}

function otaBadge(state) {
    switch (state) {
        case "VALID":
            return `<span class="badge bg-success">VALID</span>`

        case "UPDATING":
            return `<span class="badge bg-warning">UPDATING</span>`

        case "PENDING":
            return `<span class="badge bg-info">PENDING</span>`

        case "ROLLBACK":
            return `<span class="badge bg-danger">ROLLBACK</span>`

        case "IDLE":
            return `<span class="badge bg-secondary">IDLE</span>`    
        default:
            return `<span class="badge bg-secondary">UNKNOWN</span>`
    }
}

function slotCard(
    name,
    version,
    active,
    rollback,
    slot
) {
    let badge = ""

    if (active === slot) {
        badge =
            '<span class="badge bg-success">ACTIVE</span>'
    }
    else if (rollback === slot) {
        badge =
            '<span class="badge bg-danger">ROLLBACK</span>'
    }
    else {
        badge =
            '<span class="badge bg-warning">OTA</span>'
    }

    return `
    <div
        class="card bg-secondary p-3"
        style="width:160px"
    >
        <h4>${name}</h4>

        <div>${version}</div>

        <div class="mt-2">
            ${badge}
        </div>
    </div>
    `
}

function cardBorderClass(state)
{
    switch(state)
    {
        case "VALID":
            return "border-success";

        case "UPDATING":
            return "border-primary";

        case "PENDING":
            return "border-warning";

        case "ROLLBACK":
            return "border-danger";

        default:
            return "border-secondary";
    }
}