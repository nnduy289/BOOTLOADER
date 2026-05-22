async function loadDevices()
{
    const res = await fetch("/devices")

    const data = await res.json()

    let html = ""

    data.forEach(d => {

        html += `
        <tr>

            <td>${d.device_id}</td>

            <td>${d.firmware_version}</td>

            <td>${d.status}</td>

            <td>${d.ip_address}</td>

            <td>${d.last_seen}</td>

        </tr>
        `
    })

    document.getElementById(
        "deviceTable"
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

    if(data.status === "ok")
    {
        alert(
            "Firmware deployed successfully"
        )
    }
    else
    {
        alert(data.message)
    }
}